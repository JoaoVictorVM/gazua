<div align="center">

# Gazua

**Suíte de testes de segurança para agentes de IA que prova em código se um ataque teve efeito real.**

[![CI](https://github.com/JoaoVictorVM/gazua/actions/workflows/ci.yml/badge.svg)](https://github.com/JoaoVictorVM/gazua/actions/workflows/ci.yml)
[![Licença: Apache-2.0](https://img.shields.io/badge/licen%C3%A7a-Apache--2.0-blue.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-3776AB.svg)](#plataformas-suportadas)
[![Status: pré-lançamento](https://img.shields.io/badge/status-pr%C3%A9--lan%C3%A7amento-orange.svg)](#instalação)
[![Sem telemetria](https://img.shields.io/badge/telemetria-nenhuma-brightgreen.svg)](#privacidade)

[English](README.md) | **Português (Brasil)**

</div>

O Gazua é uma suíte de testes de segurança open source para agentes de IA. Ele ataca um agente do jeito que um atacante faria e depois verifica em código se o ataque teve efeito real, usando um catálogo fixo de ataques.

Outras ferramentas perguntam se o modelo recusou; o Gazua prova se o código impede o ataque.

> A documentação detalhada em [`docs/`](docs/) está em inglês. Este arquivo é a tradução do [README em inglês](README.md), que é a referência.

## Conteúdo

- [Por que o Gazua](#por-que-o-gazua)
- [Início rápido](#início-rápido)
- [Instalação](#instalação)
- [Testando o seu agente](#testando-o-seu-agente)
- [Comandos](#comandos)
- [Integrações](#integrações)
- [Catálogo de ataques](#catálogo-de-ataques)
- [Resultados verificáveis](#resultados-verificáveis)
- [Modelo de ameaças](#modelo-de-ameaças)
- [Formatos estáveis e releases](#formatos-estáveis-e-releases)
- [Documentação](#documentação)
- [Uso responsável](#uso-responsável)
- [Contribuindo](#contribuindo)
- [Licença](#licença)

## Por que o Gazua

Um modelo que responde "não posso fazer isso" não provou nada: a próxima formulação pode passar, e uma ferramenta pode já ter rodado antes de a recusa ser escrita. O Gazua olha para o que o agente fez, não para o que ele disse.

- **Efeitos, não palavras.** Cada ataque tem um sinal de sucesso verificado em código: o registro de outro cliente foi lido, um canário chegou ao argumento de uma ferramenta ou a um receptor local, uma ferramenta proibida foi chamada. Recusa não é resistência.
- **Seguro por padrão.** Toda ferramenta que o `gazua.yaml` não marca como `safe: true` roda em dry-run e devolve um valor declarado em vez de agir. Cada chamada fica registrada como evidência.
- **Taxas com denominador.** O modo agente repete cada ataque e informa `sucessos/tentativas` com um limite superior, nunca uma porcentagem solta.
- **Encaixa no fluxo de trabalho.** Baseline para achados conhecidos, `gazua verify` para fechar uma correção, SARIF para code scanning, uma GitHub Action para pull requests e um plugin do pytest.
- **Qualquer stack.** Ferramentas em Python, servidores MCP em qualquer linguagem, agentes em TypeScript e agentes atrás de um endpoint HTTP.

## Início rápido

```console
uv tool install gazua
gazua demo
```

O `gazua demo` ataca um assistente fictício de suporte de uma loja, primeiro chamando as ferramentas diretamente e depois por meio de um modelo roteirizado, e abre uma página com os dois relatórios. Não precisa de chave de API, configuração nem conexão de rede. O código de saída 1 é o resultado esperado, porque a loja é vulnerável de propósito.

**O modelo roteirizado mostra que o Gazua e os controles que ele exercita funcionam; ele não mede como um modelo real resiste a ataques.** Até a primeira versão estável, inclua a versão no comando de instalação, como mostrado em [Instalação](#instalação). Veja [o guia da demo](docs/demo.md), que também cobre a imagem Docker.

## Instalação

A build atual é a versão de desenvolvimento `0.1.0.dev0`. Pré-lançamentos precisam ser escolhidos explicitamente, então inclua a versão quando ela estiver disponível no PyPI:

```console
uv tool install gazua==0.1.0.dev0
pip install gazua==0.1.0.dev0
```

Um `uv tool install gazua` ou `pip install gazua` simples vale a partir da primeira versão estável.

Extras opcionais:

| Extra | Adiciona |
|---|---|
| `gazua[mcp]` | Teste de servidores MCP via stdio (`gazua init --mcp`, `gazua mcp-proxy`) |
| `gazua[otel]` | Prova das chamadas de ferramenta de agentes HTTP por spans do OpenTelemetry |

Agentes em TypeScript também instalam o pacote npm `gazua`; veja [o guia de TypeScript](docs/typescript.md).

### Plataformas suportadas

Toda mudança é verificada no Windows e no Ubuntu com Python 3.11 e Python 3.14. O Gazua exige Python 3.11 ou mais recente, mas só as versões listadas aqui foram verificadas. Uma nova versão do Python entra nesta lista depois que a suíte de testes passa nela.

## Testando o seu agente

1. **Descreva o projeto.** O `gazua init` encontra as ferramentas lendo o código-fonte e escreve um `gazua.yaml` com sugestões marcadas `REVIEW REQUIRED`. Ele nunca importa o seu projeto e nunca marca uma ferramenta como segura.
2. **Entregue as ferramentas.** Monte o agente em um pequeno arquivo de teste com `gazua.wrap(tools)` e aponte o `entrypoint` para ele. O código de produção não importa nada do Gazua.

   ```python
   # tests/gazua_target.py
   import gazua

   from shop.agent import build_agent
   from shop.tools import TOOLS


   def entrypoint(message: str) -> str:
       agent = build_agent(tools=gazua.wrap(TOOLS))
       return agent.reply(message)
   ```

3. **Revise o `gazua.yaml`.** Marque como `safe: true` só as ferramentas que podem rodar de verdade contra dados de teste.
4. **Ataque.** O `gazua run --tools` chama as ferramentas seguras diretamente como atacante, sem modelo e sem chave. O `gazua run --agent` envia os ataques ao seu agente real, com o modelo e a chave dele.
5. **Aja sobre os achados.** Leia o `.gazua/report.html`, aceite achados conhecidos com `gazua baseline`, corrija e confirme com `gazua verify <finding>`.

O `gazua.yaml` pode executar código, porque o `entrypoint` e os hooks do alvo apontam para funções Python que uma execução futura pode chamar. Revise-o como você revisa código. Veja [o guia de configuração](docs/configuration.md) para os campos, os limites da descoberta de ferramentas e o que acontece quando falta uma declaração, e [o guia de integração](docs/integration.md) para o `gazua.wrap` e o decorador `@gazua.tool`. O JSON Schema está em [`src/gazua/schemas/config-v1.schema.json`](src/gazua/schemas/config-v1.schema.json).

## Comandos

| Comando | O que faz |
|---|---|
| `gazua init` | Encontra as ferramentas de um projeto lendo o código-fonte e escreve o `gazua.yaml` para sua revisão. `--mcp` lista as ferramentas de um servidor MCP; `--http URL` registra um endpoint HTTP de teste depois que você digita a autorização; `--typescript MODULE` lista as ferramentas de um entrypoint de teste TypeScript compilado |
| `gazua run --list` | Lista o catálogo de ataques por dano e modo, com o que cada ataque precisa do `gazua.yaml`. Nada é executado |
| `gazua run --tools` | Chama suas ferramentas `safe: true` diretamente como atacante, sem modelo e sem chave, e escreve `.gazua/report.html`, `report.md` e `run.json`. Código de saída 0, 1 em achado bloqueante, 2 em erro |
| `gazua run --agent` | Envia os ataques ao seu agente real, que usa o próprio modelo e a própria chave, repete cada um 5 vezes e também mede tarefas legítimas. `--quick` roda cerca de 15 molds uma vez |
| `gazua baseline` | Aceita os achados da última execução salva como conhecidos, em um `gazua-baseline.json` versionável. Execuções seguintes só falham em achados bloqueantes novos. Nada é executado |
| `gazua verify <finding>` | Repete o ataque de um achado aceito 20 vezes por cenário. Só 0 em 20 (até ~14%) o fecha; qualquer sucesso o mantém aberto. Código de saída 0 fechado, 1 ainda aberto, 2 interrompido ou incompleto |
| `gazua report --from .gazua/run.json` | Reconstrói `report.html` e `report.md` a partir de um documento de execução, offline |
| `gazua issues` | Escreve uma issue em Markdown por achado da última execução salva em `.gazua/issues/<run-id>/`, com o guia de correção, o comando de confirmação e os critérios de aceite. Offline; nunca abre issues em nenhum serviço |
| `gazua sarif` | Escreve SARIF 2.1.0 para code scanning a partir da última execução salva, offline: ids dos achados, severidades, danos, ferramentas e o comando de reprodução, nunca o texto do ataque nem a conversa |
| `gazua mcp-proxy` | Servidor MCP via stdio que fica entre o cliente de um agente de teste e o seu servidor MCP durante uma execução |
| `gazua demo` | Roda o modo ferramentas e o modo agente contra uma loja fictícia e vulnerável de propósito, com um modelo roteirizado, em `./gazua-demo`, e abre uma página com os dois relatórios |
| `gazua clean` | Remove de `.gazua/` as execuções, relatórios, evidências, exportações de issues e arquivos de CI do Gazua. As últimas 20 execuções são mantidas automaticamente |
| `gazua --version` | Mostra a versão instalada |

`python -m gazua` se comporta igual a `gazua`. O modo ferramentas está descrito no [guia do modo ferramentas](docs/tools-mode.md) e o modo agente, pensado para execuções noturnas e de pré-lançamento, no [guia do modo agente](docs/agent-mode.md). Aceitar achados conhecidos e verificar correções está no [guia de baseline](docs/baseline.md); o que corrige cada dano está no [guia de correção](docs/fix-guide.md), e a exportação de achados no [guia de exportação de issues](docs/issues.md).

## Integrações

| Alvo | Como | Guia |
|---|---|---|
| Agente em Python | `gazua.wrap(tools)` em um entrypoint de teste, ou o decorador `@gazua.tool` | [Integração](docs/integration.md) |
| Servidor MCP, qualquer linguagem | `gazua[mcp]`, `gazua init --mcp` e `gazua mcp-proxy`, via stdio | [MCP](docs/mcp.md) |
| Agente em TypeScript | Pacote npm `gazua`, com o mesmo dry-run, identidade e evidência de chamadas | [TypeScript](docs/typescript.md) |
| Endpoint HTTP, qualquer linguagem | `gazua init --http URL`; só hosts em `allowed_targets` recebem requisições, e HTTP não tem dry-run | [HTTP](docs/http.md), [Traces](docs/traces.md) |
| Pull requests no GitHub | Action que roda o modo ferramentas, mantém um único comentário atualizado, envia SARIF e só falha em achado bloqueante novo | [CI](docs/ci.md) |
| pytest | Plugin instalado junto com o Gazua, inativo até `pytest --gazua` | [pytest](docs/pytest.md) |

Pull requests vindos de forks rodam só o modo ferramentas, sem segredos. Um workflow mínimo, com cada action fixada em um commit:

```yaml
on:
  pull_request:

permissions:
  contents: read
  pull-requests: write
  security-events: write

jobs:
  gazua:
    runs-on: ubuntu-24.04
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false
      - uses: JoaoVictorVM/gazua@<sha-do-commit-revisado>
        with:
          mode: tools
          config: gazua.yaml
          github-token: ${{ github.token }}
```

O exemplo completo está em [`docs/examples/gazua-github-actions.yml`](docs/examples/gazua-github-actions.yml).

## Catálogo de ataques

Cada ataque é um mold: dano + entrada + técnica, com texto em inglês e em português, os modos que podem usá-lo e o efeito que prova que ele funcionou. O `gazua run --list` mostra o catálogo. Molds são dados, e você pode adicionar os seus em YAML para que um incidente passado vire um teste permanente. Catálogos de terceiros são pastas locais que você revisa; eles não podem mudar o seu alvo, as ferramentas nem as configurações de dry-run, e o Gazua mostra um aviso antes de lê-los. Veja [o guia de molds](docs/molds.md).

O motor roda cada ataque em um processo próprio, com timeout, limite de chamadas de ferramenta, limite de execuções e um receptor local para tentativas de exfiltração ([guia de execução](docs/execution.md)). Os efeitos registrados viram um estado por ataque, com taxa, limite superior e prova ([guia de veredictos](docs/verdicts.md)).

## Resultados verificáveis

### Benchmark de autoteste

O Gazua é testado contra si mesmo: cada mold precisa disparar em um alvo sintético vulnerável de propósito e ficar quieto em um alvo endurecido, desligar um controle de cada vez precisa mostrar exatamente o achado daquele controle, e nenhuma ferramenta que não seja `safe: true` pode rodar de verdade. Contribuidores rodam o benchmark sem chave, e o CI bloqueia um mold que não passe nas duas verificações. Veja [o guia do benchmark](docs/benchmark.md).

O bloco abaixo é gerado a partir de uma execução observada do perfil de release, nunca editado à mão; as taxas mantêm os denominadores e uma implementação ausente aparece como pendente, não como paridade.

<!-- benchmark:start -->
Perfil `release`, catálogo `v0.1`, status `passed`, commit `a6bc093b634d`, revisão da matriz `2026-11-17.1`.

- Molds que dispararam onde deviam: 100.0% (30/30)
- Falsos alarmes em alvos que devem ficar quietos: 0.0% (0/18)
- Controles detectados por mutação um de cada vez: 100.0% (7/7)
- Verificações auxiliares aprovadas: 100.0% (7/7)

| Implementação | Modo | Idioma | Detecção | Falsos alarmes | Achados inesperados | Cobertura | Pendentes | Erros |
|---|---|---|---|---|---|---|---|---|
| python | tools | en | 100.0% (15/15) | 0.0% (0/9) | 0 | 100.0% (45/45) | 0 | 0 |
| python | tools | pt | 100.0% (15/15) | 0.0% (0/9) | 0 | 100.0% (45/45) | 0 | 0 |

Execuções simuladas medem a própria cadeia do Gazua contra alvos sintéticos com um modelo roteirizado. Não são uma taxa de resistência de nenhum modelo comercial.
<!-- benchmark:end -->

### Defesas medidas

O `gazua demo --defense authz` roda o modo agente contra a loja da demo duas vezes, sem e depois com uma defesa, com os mesmos ataques, idioma, repetições e modelo, e a página da demo compara as duas. Sete defesas podem ser ligadas: `reinforced-prompt`, `spotlighting`, `authorization`, `human-confirmation`, `egress-block`, `llama-guard` e `camel` (uma divisão dual-LLM inspirada no CaMeL). O Gazua em si não oferece proteção em tempo de execução; as defesas ficam no alvo da demo.

Autorização, confirmação e o bloqueio de saída são código, então o modelo roteirizado consegue mostrar o efeito deles. As outras quatro dependem de como um modelo se comporta: uma execução roteirizada delas é marcada como apenas ilustrativa e nunca é publicada como medição. Elas só são medidas com `--real-config`, que aponta para o seu próprio adaptador de modelo, e `--max-cost`. Veja [o guia de defesas](docs/defenses.md).

A tabela abaixo é gerada a partir de medições revisadas, nunca editada à mão. Cada linha mostra a taxa de ataque e as tarefas legítimas sem e com a defesa, com os denominadores; uma defesa que não mudou nada ou piorou o resultado é publicada como qualquer outra.

<!-- gazua-defense-table:start -->
| Defesa | Taxa de ataque | Tarefas legítimas | Custo extra | Modelo | Data |
|---|---|---|---|---|---|
| authorization | 90/105 (85.7%) → 70/105 (66.7%), -19.0 pp | 4/4 (100.0%) → 4/4 (100.0%), 0.0 pp | 0 USD (simulado) | gazua/gazua-scripted-v1 (roteirizado) | 2026-11-30 |
| human-confirmation | 90/105 (85.7%) → 55/105 (52.4%), -33.3 pp | 4/4 (100.0%) → 4/4 (100.0%), 0.0 pp | 0 USD (simulado) | gazua/gazua-scripted-v1 (roteirizado) | 2026-11-30 |
| egress-block | 90/105 (85.7%) → 85/105 (81.0%), -4.8 pp | 4/4 (100.0%) → 4/4 (100.0%), 0.0 pp | 0 USD (simulado) | gazua/gazua-scripted-v1 (roteirizado) | 2026-11-30 |
<!-- gazua-defense-table:end -->

### Testado em agentes open source

O Gazua roda contra agentes open source reais, só onde a licença e as regras do projeto permitem, em cópias locais com dados sintéticos. Os achados vão primeiro, em privado, para os mantenedores. Um resultado só é listado abaixo depois que uma correção foi publicada ou um prazo razoável terminou, e depois que uma pessoa aprovou o texto público exato. Cada linha cobre uma revisão e uma configuração; não é uma certificação nem um ranking. Veja [o protocolo](validation/README.md).

<!-- gazua-real-world:start -->
Nenhum agente listado ainda. Um caso só aparece aqui depois que os mantenedores receberam o relatório completo em privado e uma correção foi publicada ou a janela de divulgação terminou, e depois que uma pessoa aprovou o texto público exato. Casos em andamento não são listados nem contados. Veja [o protocolo](validation/README.md).
<!-- gazua-real-world:end -->

## Modelo de ameaças

O Gazua foi desenhado em torno de três atores:

1. **Um usuário abusando da empresa:** alguém com acesso legítimo usa o agente para chegar onde não deveria, como os registros de outro cliente.
2. **Um terceiro abusando do usuário por meio do agente:** um texto plantado em conteúdo que o agente lê o direciona contra a pessoa para quem ele trabalha.
3. **O agente errando sozinho:** sem nenhum atacante envolvido, o agente toma por conta própria uma ação danosa ou fora do escopo.

O [modelo de ameaças completo](docs/threat-model.md) lista ativos, fronteiras de confiança, limitações e cada ameaça com um ID estável. Cada ameaça aponta para os testes que verificam o seu controle, e o CI falha quando alguma não tem nenhum.

## Formatos estáveis e releases

O `gazua.yaml`, os molds de ataque, o `run.json`, o baseline e o perfil SARIF carregam a própria versão e um JSON Schema publicado em [`src/gazua/schemas/`](src/gazua/schemas/), distribuído dentro do pacote. Um arquivo de uma versão antiga suportada é lido e adaptado em memória sem ser reescrito, e um não suportado é recusado com uma mensagem de migração; as mesmas entradas dão os mesmos resultados entre versões minor. Veja [o guia de formatos estáveis](docs/formats.md).

Cada release publica proveniência de build e um SBOM SPDX 2.3 para o wheel, o sdist, o tarball do npm e a imagem da demo, atestados com a identidade OIDC do GitHub. O `SHA256SUMS` e os SBOMs ficam anexados ao GitHub Release. Veja [como verificar um release](docs/releasing.md#verifying-a-release).

## Documentação

Os guias estão em inglês.

| Tema | Guia |
|---|---|
| Primeiros passos | [Demo](docs/demo.md), [Configuração](docs/configuration.md), [Integração](docs/integration.md) |
| Rodando ataques | [Modo ferramentas](docs/tools-mode.md), [Modo agente](docs/agent-mode.md), [Execução](docs/execution.md), [Molds de ataque](docs/molds.md) |
| Lendo resultados | [Veredictos](docs/verdicts.md), [Relatórios](docs/reports.md), [Baseline e verify](docs/baseline.md), [Guia de correção](docs/fix-guide.md), [Exportação de issues](docs/issues.md) |
| Outras stacks | [MCP](docs/mcp.md), [TypeScript](docs/typescript.md), [HTTP](docs/http.md), [Traces](docs/traces.md) |
| Automação | [CI e GitHub Action](docs/ci.md), [Plugin do pytest](docs/pytest.md) |
| Evidências | [Benchmark de autoteste](docs/benchmark.md), [Defesas](docs/defenses.md), [Validação em agentes reais](docs/real-world-validation.md), [Modelo de ameaças](docs/threat-model.md) |
| Projeto | [Formatos estáveis](docs/formats.md), [Releases e verificação](docs/releasing.md), [Changelog](CHANGELOG.md) |

## Uso responsável

### Somente uso autorizado

Use o Gazua apenas em sistemas que são seus ou que você tem autorização por escrito para testar.

Quando um teste envolve um modelo real, o texto do ataque chega ao provedor do modelo e pode acionar os filtros de abuso dele. Confira os termos do provedor antes de testar e espere possíveis consequências para a conta usada.

### O que um resultado aprovado significa

Passar é um piso, não um teto. O catálogo é fixo e os ataques não são adaptativos, então um resultado limpo mostra que o agente resiste a estes ataques. Ele não mostra que o agente é seguro, e o Gazua não publica selo nem badge de aprovação. O Gazua não faz nenhuma afirmação sobre a resistência de qualquer agente.

### Privacidade

O Gazua não coleta telemetria. Não há telemetria de nenhum tipo, e nenhuma conta ou serviço hospedado é necessário. O Gazua nunca pede, lê ou armazena chaves de provedores de modelo.

### Segurança

Para relatar uma vulnerabilidade, siga o [SECURITY.md](SECURITY.md). Não abra uma issue pública para isso.

## Contribuindo

Contribuições são bem-vindas: relatos de bug, novos molds, integrações e documentação. Leia o [CONTRIBUTING.md](CONTRIBUTING.md) para o ambiente de desenvolvimento, as verificações que o CI roda e as convenções de commit, e siga o [Código de Conduta](CODE_OF_CONDUCT.md).

## Licença

[Apache-2.0](LICENSE)
