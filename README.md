# .github

Regras de CI centrais da NoHarm. Os repositorios da organizacao consomem este
workflow com um `.github/workflows/shared.yml` de tres linhas:

```yaml
jobs:
  call-shared:
    uses: noharm-ai/.github/.github/workflows/default.yml@main
```

Como o `ref` e `@main`, qualquer mudanca aqui vale para todos os repositorios no
PR seguinte.

## O que e verificado

| Job | Verificacao | Bloqueia? |
|---|---|---|
| `security-checks` | versoes fixas (`package.json`, `requirements.txt`, `pyproject.toml`), actions pinadas por SHA, `sfw` nos gerenciadores de pacote | sim |
| `security-checks` | nenhum `.env` commitado (so `.env.example`/`.sample`/`.template`/`.dist`) | **sim** |
| `secret-scan` | segredos reais (gitleaks, ruleset padrao) | **sim** |
| `secret-scan` | dados sensiveis de infra (IP publico, endpoint AWS, account ID, IDs de VPC) | nao (aviso) |
| `secret-scan` | PII brasileira: CPF, CNPJ, CNS, telefone | nao (aviso) |
| `secret-scan` | variavel com nome de segredo em `.env.example` e demais dotenv (`env-secret-scan.py`) | **sim** |
| `iac-policy` | `cfn-lint` + cfn-guard IAM least-privilege (`iam-least-privilege.guard`) | sim |
| `iac-policy` | cfn-guard dados sensiveis em template (`no-sensitive-data.guard`) | nao (aviso) |
| `iac-policy` | segredo em variavel de ambiente de Lambda/ECS/Batch (`env-secret-scan.py`) | **sim** |

O escopo da varredura de segredos e a **arvore de trabalho**, nao o historico
do git. Um segredo que ja foi commitado e depois removido nao aparece aqui — a
correcao para esse caso e rotacionar a credencial, nao ajustar a CI.

O gitleaks detecta por formato de provedor (Stripe, GitHub, Slack…) e por
entropia com uma palavra-chave por perto (`key`, `token`, `secret`). Uma string
solta, sem contexto, pode passar: no gitleaks 8.30.1 um `AKIA...` sintetico so
e pego pela regra `generic-api-key`, e apenas quando ha uma atribuicao do tipo
`key = "..."` na linha. Ou seja, a varredura e uma rede de seguranca, nao uma
garantia — o review continua valendo.

Achados de infraestrutura aparecem como anotacao na aba **Files** do PR (o
`gitleaks` sozinho nao anota; a conversao e feita por
`security/gitleaks-annotate.py`). Os de PII tambem.

## Modo de aplicacao

O `default.yml` aceita dois inputs opcionais:

```yaml
jobs:
  call-shared:
    uses: noharm-ai/.github/.github/workflows/default.yml@main
    with:
      secret_scan_blocking: true     # padrao
      sensitive_data_blocking: true  # padrao
      env_secret_blocking: true      # padrao
```

Ambos bloqueiam por padrao: segredos, dados sensiveis de infraestrutura
(`sg-`/`subnet-`, account IDs) e PII (CPF/CNPJ/CNS) reprovam o PR.

Um repositorio com ocorrencias antigas ainda por limpar pode passar
`sensitive_data_blocking: false` para degradar infra e PII a aviso enquanto faz
a limpeza — os achados continuam anotados na aba **Files**, sem reprovar o PR.

`env_secret_blocking: false` faz o mesmo para segredo em variavel de ambiente
(nos templates e no `.env.example`), enquanto o repositorio migra para o
Secrets Manager.

## Segredo em variavel de ambiente

Variavel de ambiente de Lambda (e de container ECS) fica em texto claro na
configuracao do recurso, legivel por quem tem `lambda:GetFunctionConfiguration`.
Parametro `NoEcho` e `{{resolve:secretsmanager:...}}` nao resolvem: os dois
somem do console do CloudFormation, mas o valor e gravado no env no deploy.

O template passa so a **referencia**; o codigo busca o valor no Secrets Manager
no cold start:

```yaml
Environment:
  Variables:
    SECRET_ENV: "DB_PASSWORD=prod/app/db#password"   # VAR=secret-id#chave
    DB_SECRET_ID: !Ref DbSecretName
    SERVICE_ACCOUNT_SECRET_ARN: !Ref ServiceAccountSecretArn
```

O `env-secret-scan.py` le `Environment.Variables` de `AWS::Serverless::Function`
e `AWS::Lambda::Function`, o `Globals.Function` e o `Environment` dos containers
de `AWS::ECS::TaskDefinition` e `AWS::Batch::JobDefinition`, e reprova:

| Regra | O que pega | Exemplo |
|---|---|---|
| `env-secret-name` | nome de segredo que nao termina em sufixo de referencia (`_ARN`, `_ID`, `_NAME`, `_PATH`, `_ENV`…) | `DB_PASSWORD: !Ref DbPassword` |
| `env-secret-param` | valor que referencia um `Parameter` com nome de segredo | `API_ACME: !Ref AcmeApiKey` |
| `env-secret-resolve` | `{{resolve:secretsmanager:…}}` / `ssm-secure` no valor | `X: '{{resolve:secretsmanager:prod/app}}'` |
| `env-secret-noecho` | valor que referencia um `Parameter` `NoEcho`, com qualquer nome | `API_ACME: !Ref ApiAcme` |

`NoEcho` e o autor dizendo que o valor e sensivel; no env ele deixa de ser
escondido. O achado se resolve de um dos dois jeitos: o valor e segredo e vai
para o Secrets Manager, ou nao e (usuario de SMTP, client id) e o `NoEcho` sai
do parametro.

As tres primeiras regras olham o **nome**, porque o valor chega por `!Ref` e
nao existe no template. E uma convencao, nao uma prova: `ACME: !Ref Acme` com
`Acme` sem `NoEcho` passa. `*_KEY` sem qualificador (`API_`, `SECRET_`,
`PRIVATE_`…) nao conta como nome de segredo — senao `REPORT_S3_KEY` (chave de
objeto) seria achado.
O mesmo vale para `*_PASS`: `SMTP_PASS`/`DB_PASS` contam, `RENDER_SECOND_PASS`
(flag de "segunda passada") nao.

Fora de escopo: `docker-compose`, `amplify.yml`, `env:` de workflow e o codigo
da aplicacao (que continua lendo `os.environ` depois que o loader popula).

## Arquivo `.env`

Nenhum `.env` ou `.env.<algo>` pode estar commitado (`.env.dev`, `.env.docker`,
`.env.production`…). O gitleaks le o conteudo, mas so pega valor com formato de
provedor ou entropia — `DB_PASSWORD=senha123` passa. Aqui o criterio e o arquivo
existir.

Para documentar as variaveis que o projeto usa, commite um `.env.example`
(valem tambem `.env.sample`, `.env.template`, `.env.dist` e compostos como
`.env.local.example`). Esse arquivo continua passando pelo gitleaks e pelo
`pii-scan.py` como qualquer outro.

O exemplo segue a mesma regra dos templates: **variavel com nome de segredo nao
entra**, nem vazia, nem comentada. `DB_PASSWORD=` no `.env.example` documenta
que a aplicacao espera a senha pelo env. Liste so a referencia:

```bash
# reprovado (regra env-secret-name)
DB_PASSWORD=
# ANTHROPIC_API_KEY=

# aceito
SECRET_ENV=DB_PASSWORD=dev/app/db#password
DB_SECRET_ID=dev/app/db
```

O criterio de nome e o mesmo de `env-secret-name` acima (sufixos de referencia,
`*_KEY`/`*_PASS` so com qualificador). Supressao por linha com
`noharm:allow-env-secret` — por exemplo, uma chave publica de frontend.

So entram arquivos rastreados pelo git cujo **nome** e `.env` ou comeca com
`.env.`: `versions.env`, `task.env` e `.envrc` nao sao pegos.

Corrigir: `git rm --cached .env`, adicionar ao `.gitignore`. Se o arquivo ja
teve credencial real, rotacione — o valor continua no historico do git.

Um dotenv que precisa ter esse nome e so tem valor publico (ex.:
`.env.production` do Vite com `VITE_*`) pode levar `noharm:allow-env-file` em um
comentario dentro do arquivo.

## Como silenciar um achado

Sao dois mecanismos diferentes; **nao sao intercambiaveis**:

| Camada | Supressao na linha |
|---|---|
| gitleaks (segredos e infra) | `gitleaks:allow` |
| `pii-scan.py` (CPF/CNPJ/CNS/telefone) | `noharm:allow-pii` |
| `env-secret-scan.py` (segredo em env de template) | `noharm:allow-env-secret` |
| `.env` commitado | `noharm:allow-env-file` (em um comentario do arquivo) |

Para um modulo cuja razao de existir e manipular PII — a suite que testa
normalizacao de telefone, por exemplo — suprimir linha a linha vira ruido. Nesse
caso use `noharm:allow-pii-file` em qualquer lugar do arquivo e ele inteiro sai
da varredura.

```python
BASTION_IP = "203.0.113.10"     # gitleaks:allow — IP publico documentado no runbook
CPF_FIXTURE = "111.222.333-44"  # noharm:allow-pii — fixture com digito verificador invalido
TELEFONE    = "(51) 99999-9999"  # noharm:allow-pii — placeholder, nao corresponde a ninguem
```

Para um valor que se repete em varios lugares, prefira
`security/allowlist.txt` (apenas CPF/CNPJ/CNS) em vez de espalhar comentarios.

Se o achado for legitimo, a correcao e tirar o dado do codigo: use Parameter,
SSM ou variavel de ambiente. Para **segredo** a variavel de ambiente nao serve
(ver acima): o valor fica no Secrets Manager e o env leva so a referencia.

## Arquivos

- `.github/workflows/default.yml` — o workflow reutilizavel
- `security/gitleaks.toml` — regras de segredos (bloqueante)
- `security/gitleaks-infra.toml` — regras de infra (aviso)
- `security/pii-scan.py` — CPF/CNPJ/CNS por digito verificador; telefone por DDD + prefixo
- `security/gitleaks-annotate.py` — converte o JSON do gitleaks em anotacoes do PR
- `security/allowlist.txt` — valores liberados para o `pii-scan.py`
- `security/env-secret-scan.py` — segredo em variavel de ambiente: Lambda/ECS/Batch nos templates e nome de segredo em `.env.example`
- `cfn-guard/iam-least-privilege.guard` — IAM least-privilege em templates SAM
- `cfn-guard/no-sensitive-data.guard` — senha em texto plano, CIDR publico, IDs de rede
- `amazon-q-developer-instructions.md` — instrucoes de review para o Amazon Q

## Rodando localmente antes do PR

```bash
gitleaks dir . --config /caminho/para/.github/security/gitleaks.toml --no-banner --redact
gitleaks dir . --config /caminho/para/.github/security/gitleaks-infra.toml --no-banner --redact
python /caminho/para/.github/security/pii-scan.py .
# precisa de PyYAML (ja vem com o cfn-lint)
python /caminho/para/.github/security/env-secret-scan.py backend/template.yaml --blocking
python /caminho/para/.github/security/env-secret-scan.py backend/.env.example --blocking
```
