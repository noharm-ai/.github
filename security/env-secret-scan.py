#!/usr/bin/env python3
"""Bloqueia segredo em variavel de ambiente: templates CloudFormation/SAM e arquivos .env.

Por que isto existe: variavel de ambiente de Lambda fica em texto claro na
configuracao da funcao, legivel por quem tem `lambda:GetFunctionConfiguration`
(e pelo console). Parametro `NoEcho` e `{{resolve:secretsmanager:...}}` nao
mudam isso — os dois somem do console do CloudFormation, mas o valor resolvido
e gravado no env da funcao no deploy.

O padrao da organizacao e o env carregar so a REFERENCIA e o codigo buscar o
valor no Secrets Manager no cold start:

    SECRET_ENV: "DB_PASSWORD=prod/app/db#password"   # VAR=secret-id#chave
    DB_SECRET_ID: !Ref DbSecretName
    SERVICE_ACCOUNT_SECRET_ARN: !Ref ServiceAccountSecretArn

Por que um script e nao uma regra do cfn-guard: o cfn-guard nao tem escape
hatch por linha, nao anota a linha na aba Files do PR, e as regras de
Parameter abaixo precisam cruzar o `!Ref` com a secao Parameters.

Regras (um achado por variavel, a mais especifica vence):
  env-secret-resolve  valor com `{{resolve:secretsmanager:}}` / `ssm-secure`
  env-secret-name     o NOME da variavel e de segredo (DB_PASSWORD, SECRET_KEY,
                      *_API_KEY, *_TOKEN...) e nao termina em sufixo de
                      referencia (_ARN, _ID, _NAME, _PATH, _ENV...). `*_KEY`
                      e `*_PASS` sem qualificador so contam se o valor vem
                      de Parameter NoEcho — senao sao chave de objeto do S3
                      e flag de "passada".
  env-secret-param    o valor referencia (!Ref/!Sub) um Parameter cujo nome e
                      de segredo (ex.: `API_ACME: !Ref AcmeApiKey`)
  env-secret-noecho   o valor referencia um Parameter `NoEcho`, qualquer que
                      seja o nome. NoEcho e o autor dizendo que o valor e
                      sensivel; no env ele deixa de ser escondido. Ou e
                      segredo (vai para o Secrets Manager), ou nao e (e o
                      NoEcho sai do parametro). E o unico sinal quando nem
                      a variavel nem o parametro tem nome de segredo
                      (`API_ACME: !Ref ApiAcme`).

As tres primeiras regras olham o NOME, porque o valor chega por `!Ref` e nao
existe no template; a quarta olha o NoEcho. Continua sendo convencao, nao
prova — `ACME: !Ref Acme` com Acme sem NoEcho passa. O review continua valendo.

Escape hatch: comentario `noharm:allow-env-secret` na linha da variavel.

Arquivos dotenv (`.env.example` e os demais `.env*` commitados): a mesma
ideia, pela regra env-secret-name. Uma variavel com nome de segredo no
`.env.example` documenta que a aplicacao espera o segredo pelo env — mesmo
vazia, e mesmo comentada (`# DB_PASSWORD=`). O exemplo lista so a referencia
(`SECRET_ENV=`, `DB_SECRET_ID=`). O arquivo e tratado como dotenv quando o
NOME e `.env` ou comeca com `.env.`; todo o resto e lido como template.

Template depende de PyYAML, que ja vem com o cfn-lint no job `iac-policy` —
por isso nao ha `pip install` proprio aqui. Dotenv usa so a biblioteca padrao
(roda no job `secret-scan`, que nao instala nada).

Uso:
    python env-secret-scan.py ARQUIVO [ARQUIVO...] [--blocking]
"""

import argparse
import os
import re
import sys

try:
    import yaml
except ImportError:  # so os templates precisam dele
    yaml = None

ALLOW_MARKER = "noharm:allow-env-secret"

LAMBDA_TYPES = {"AWS::Serverless::Function", "AWS::Lambda::Function"}
ECS_TYPES = {"AWS::ECS::TaskDefinition"}
BATCH_TYPES = {"AWS::Batch::JobDefinition"}

# Palavra que, sozinha, marca o nome como segredo. `token` so no singular:
# MAX_TOKENS / LLM_MAX_TOKENS sao limite de modelo, nao credencial.
SECRET_WORDS = {
    "password", "passwd", "passphrase", "pwd", "senha",
    "secret", "segredo", "token", "credential",
    "apikey", "privatekey", "dsn",
}

# Plural que vale o mesmo que o singular. `tokens` fica de fora de proposito
# (ver acima). Sem isto um `ACCESS_KEYS` passava.
PLURALS = {
    "passwords": "password", "senhas": "senha", "secrets": "secret",
    "segredos": "segredo", "credentials": "credential", "apikeys": "apikey",
    "keys": "key",
}

# Pares que so sao segredo juntos. Valem mesmo com sufixo neutro no fim
# (DATABASE_URL termina em `url`), porque o valor embute a senha.
SECRET_PHRASES = {
    ("connection", "string"), ("conn", "string"), ("conn", "str"),
    ("database", "url"), ("db", "url"),
}

# Palavras FRACAS: sozinhas nao sao segredo.
#   key   REPORT_S3_KEY e `DatasetKey` sao o caminho de um objeto no S3.
#   pass  RENDER_SECOND_PASS e uma flag booleana de "segunda passada".
# Os dois casos apareceram como falso positivo em templates reais.
# So contam quando a palavra anterior diz que e credencial...
WEAK_WORDS = {
    "key": {
        "api", "private", "secret", "access", "signing", "sign", "encryption",
        "encrypt", "auth", "sdk", "license", "master", "jwt", "hmac", "ssh",
    },
    "pass": {
        "db", "database", "smtp", "mail", "email", "pg", "postgres",
        "postgresql", "mysql", "redis", "replica", "admin", "root", "user",
        "ftp", "sftp", "ssh", "proxy", "basic", "auth",
    },
}
# ...ou quando ha um sinal estrutural: o valor vem de um Parameter `NoEcho`
# (ver `noecho` em looks_secret). `ACME_KEY: !Ref AcmeKey` com AcmeKey NoEcho
# e pego; um `*_KEY` que aponta para parametro comum, nao.

# Palavra que transforma o nome em REFERENCIA ao segredo (ou em configuracao
# sobre ele): SECRET_ARN, DB_SECRET_ID, SECRET_ENV, TOKEN_TTL, TOKEN_URL.
# Neutraliza a palavra de segredo imediatamente anterior, ou o nome inteiro
# quando e a ultima palavra.
NEUTRAL_WORDS = {
    "arn", "id", "ids", "name", "names", "path", "file", "dir", "env",
    "param", "parameter", "ref", "prefix", "suffix",
    "ttl", "expiry", "expiration", "expires", "seconds", "minutes", "hours",
    "days", "url", "uri", "endpoint", "host", "region", "version", "type",
    "enabled", "disabled", "required", "length", "len", "size",
    "algorithm", "alg", "header", "cookie", "issuer", "audience",
    "manager", "provider", "source", "mode",
}

RESOLVE_RE = re.compile(r"\{\{\s*resolve:(secretsmanager|ssm-secure):", re.I)
SUB_VAR_RE = re.compile(r"\$\{([A-Za-z0-9]+)\}")
# S3DataBucket -> S3, Data, Bucket ; AcmeApiKey -> Acme, Api, Key ;
# APIKey -> API, Key
CAMEL_RE = re.compile(r"[A-Z]+\d*(?![a-z])|[A-Z]?[a-z]+\d*|\d+")

MESSAGES = {
    "env-secret-resolve": "usa {{resolve:...}}, que grava o valor resolvido no env",
    "env-secret-name": "tem nome de segredo",
    "env-secret-param": "recebe um Parameter com nome de segredo",
    "env-secret-noecho": "recebe um Parameter NoEcho",
}


def words(name):
    """Quebra DB_PASSWORD / DbPassword / dbPassword em palavras minusculas."""
    out = []
    for part in re.split(r"[^A-Za-z0-9]+", name):
        if not part:
            continue
        if part.upper() == part or part.lower() == part:
            out.append(part.lower())
        else:
            out.extend(w.lower() for w in CAMEL_RE.findall(part))
    return out


def looks_secret(name, noecho=False):
    """True quando o nome indica que o VALOR e um segredo (e nao a referencia).

    `noecho`: o valor vem de um Parameter NoEcho, entao palavra fraca (`key`,
    `pass`) sem qualificador tambem conta.
    """
    ws = [PLURALS.get(w, w) for w in words(name)]
    if not ws:
        return False
    for i in range(len(ws) - 1):
        if (ws[i], ws[i + 1]) in SECRET_PHRASES:
            return True
    last_neutral = ws[-1] in NEUTRAL_WORDS
    for i, word in enumerate(ws):
        if word in WEAK_WORDS:
            if not noecho and (i == 0 or ws[i - 1] not in WEAK_WORDS[word]):
                continue
        elif word not in SECRET_WORDS:
            continue
        nxt = ws[i + 1] if i + 1 < len(ws) else None
        if nxt in NEUTRAL_WORDS or (last_neutral and nxt is not None):
            continue
        return True
    return False


# --- navegacao na arvore de nos do PyYAML ---------------------------------
# Usamos `yaml.compose` (nos) e nao `yaml.load` (objetos): os nos guardam a
# linha de cada chave e aceitam as tags do CloudFormation (!Ref, !Sub) sem
# precisar registrar um construtor para cada uma.

def child(node, key):
    if not isinstance(node, yaml.MappingNode):
        return None
    for k, v in node.value:
        if isinstance(k, yaml.ScalarNode) and k.value == key:
            return v
    return None


def path(node, *keys):
    for key in keys:
        node = child(node, key)
        if node is None:
            return None
    return node


def scalar(node):
    return node.value if isinstance(node, yaml.ScalarNode) else None


def mappings(node):
    """Mapas alcancaveis atravessando !If / Fn::If / listas.

    `Variables: !If [Prod, {A: 1}, {B: 2}]` e raro mas valido; sem isto o
    bloco inteiro passaria sem ser lido.
    """
    if isinstance(node, yaml.SequenceNode):
        for item in node.value:
            yield from mappings(item)
    elif isinstance(node, yaml.MappingNode):
        keys = [scalar(k) for k, _ in node.value]
        if keys == ["Fn::If"]:
            yield from mappings(node.value[0][1])
        else:
            yield node


def referenced(node):
    """(nomes referenciados por Ref/Sub, textos escalares) dentro de um valor."""
    refs, texts = set(), []

    def walk(n, in_sub=False):
        if isinstance(n, yaml.ScalarNode):
            texts.append(n.value)
            if n.tag == "!Ref":
                refs.add(n.value)
            elif n.tag == "!Sub" or in_sub:
                refs.update(SUB_VAR_RE.findall(n.value))
        elif isinstance(n, yaml.SequenceNode):
            sub = in_sub or n.tag == "!Sub"
            for item in n.value:
                walk(item, sub)
        elif isinstance(n, yaml.MappingNode):
            for k, v in n.value:
                key = scalar(k)
                if key == "Ref" and isinstance(v, yaml.ScalarNode):
                    refs.add(v.value)
                    texts.append(v.value)
                else:
                    walk(v, in_sub or key == "Fn::Sub")

    walk(node)
    return refs, texts


def env_entries(root):
    """Gera (dono, no_do_nome, nome, no_do_valor) para cada variavel de ambiente."""
    def lambda_vars(owner, env):
        for variables in mappings(child(env, "Variables")) if env else ():
            for k, v in variables.value:
                if scalar(k) is not None:
                    yield owner, k, k.value, v

    yield from lambda_vars(
        "Globals.Function", path(root, "Globals", "Function", "Environment")
    )

    resources = child(root, "Resources")
    if not isinstance(resources, yaml.MappingNode):
        return
    for name_node, resource in resources.value:
        owner = scalar(name_node) or "?"
        rtype = scalar(child(resource, "Type"))
        props = child(resource, "Properties")
        if rtype in LAMBDA_TYPES:
            yield from lambda_vars(owner, child(props, "Environment"))
        elif rtype in ECS_TYPES | BATCH_TYPES:
            # No ECS/Batch o lugar do segredo e `Secrets` (valueFrom), nao
            # `Environment`.
            if rtype in ECS_TYPES:
                containers = list(mappings(child(props, "ContainerDefinitions")))
            else:
                containers = list(mappings(child(props, "ContainerProperties")))
                for task in mappings(path(props, "EcsProperties", "TaskProperties")):
                    containers.extend(mappings(child(task, "Containers")))
            for container in containers:
                for item in mappings(child(container, "Environment")):
                    key = child(item, "Name")
                    if scalar(key) is not None:
                        yield owner, key, key.value, child(item, "Value")


# `NOME=valor`, com `export` opcional e tambem quando a linha esta comentada:
# `# CLAUDE_SDK_KEY=...` documenta a variavel (e pode carregar valor) do mesmo
# jeito. Prosa que por acaso tem essa forma se resolve com o marcador.
DOTENV_RE = re.compile(r"^\s*(?:#\s*)?(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=")


def is_dotenv(file_path):
    base = os.path.basename(file_path)
    return base == ".env" or base.startswith(".env.")


def scan_dotenv(file_path):
    """Mesmo contrato de scan(), para arquivo dotenv."""
    try:
        with open(file_path, encoding="utf-8") as handle:
            lines = handle.read().splitlines()
    except (OSError, UnicodeDecodeError) as exc:
        return [], str(exc)
    owner = os.path.basename(file_path)
    findings = []
    for number, line in enumerate(lines, 1):
        match = DOTENV_RE.match(line)
        if not match or ALLOW_MARKER in line:
            continue
        if looks_secret(match.group(1)):
            findings.append((number, "env-secret-name", owner, match.group(1), ""))
    return findings, None


def scan(template_path):
    """Devolve (achados, erro). Achado: (linha, regra, dono, variavel, detalhe)."""
    if yaml is None:
        return [], "PyYAML ausente (ele vem com o cfn-lint)"
    try:
        with open(template_path, encoding="utf-8") as handle:
            text = handle.read()
        root = yaml.compose(text, Loader=yaml.SafeLoader)
    except (OSError, UnicodeDecodeError, yaml.YAMLError) as exc:
        return [], str(exc)
    lines = text.splitlines()

    params = child(root, "Parameters")
    noecho = {}  # nome do Parameter -> e NoEcho?
    if isinstance(params, yaml.MappingNode):
        for k, v in params.value:
            if scalar(k) is not None:
                flag = scalar(child(v, "NoEcho")) or ""
                noecho[k.value] = flag.lower() == "true"

    findings = []
    for owner, key_node, name, value in env_entries(root):
        line = key_node.start_mark.line + 1
        if line <= len(lines) and ALLOW_MARKER in lines[line - 1]:
            continue
        refs, texts = referenced(value) if value is not None else (set(), [])
        used = sorted(r for r in refs if r in noecho)
        secret_params = [r for r in used if looks_secret(r, noecho[r])]
        if any(RESOLVE_RE.search(t) for t in texts):
            findings.append((line, "env-secret-resolve", owner, name, ""))
        elif looks_secret(name, any(noecho[r] for r in used)):
            findings.append((line, "env-secret-name", owner, name, ""))
        elif secret_params:
            findings.append(
                (line, "env-secret-param", owner, name, ", ".join(secret_params))
            )
        elif any(noecho[r] for r in used):
            hidden = ", ".join(r for r in used if noecho[r])
            findings.append((line, "env-secret-noecho", owner, name, hidden))
    return findings, None


def clean(value):
    # Caminho, nome de recurso e nome de variavel vem do PR e viram workflow
    # command; uma quebra de linha (ou `::`) embutida forjaria anotacoes.
    return str(value).replace("\r", " ").replace("\n", " ").replace("::", ": :")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("files", nargs="+")
    parser.add_argument("--blocking", action="store_true",
                        help="sai com codigo 1 quando houver achados")
    args = parser.parse_args()

    level = "error" if args.blocking else "warning"
    total = 0
    broken = False
    for file_path in args.files:
        rel = clean(file_path[2:] if file_path.startswith("./") else file_path)
        dotenv = is_dotenv(file_path)
        findings, error = scan_dotenv(file_path) if dotenv else scan(file_path)
        if error:
            # Erro duro mesmo em modo aviso: arquivo que nao foi lido e
            # indistinguivel de arquivo sem achados.
            print(f"::error file={rel}::env-secret-scan nao conseguiu ler o arquivo: "
                  f"{clean(error)}")
            broken = True
            continue
        if dotenv:
            hint = (
                "Segredo nao entra por variavel de ambiente: documente so a "
                "referencia (SECRET_ENV, *_SECRET_ARN, *_SECRET_ID) e busque o valor "
                "no Secrets Manager em runtime."
            )
        else:
            hint = (
                "O env fica em texto claro na configuracao da funcao: passe so a "
                "referencia (SECRET_ENV, *_SECRET_ARN, *_SECRET_ID) e busque o valor "
                "no Secrets Manager em runtime."
            )
        for line, rule, owner, name, detail in findings:
            extra = f" ({clean(detail)})" if detail else ""
            if rule == "env-secret-noecho":
                extra += "; se o valor nao e segredo, tire o NoEcho do parametro"
            print(
                f"::{level} file={rel},line={line}::[{rule}] {clean(owner)}: variavel de "
                f"ambiente {clean(name)} {MESSAGES[rule]}{extra}. {hint} "
                f"Para suprimir: `{ALLOW_MARKER}` na linha."
            )
        total += len(findings)

    if broken:
        return 2
    if total:
        print(f"env-secret-scan: {total} variavel(is) de ambiente com segredo.")
        return 1 if args.blocking else 0
    print("env-secret-scan: nenhum segredo em variavel de ambiente.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
