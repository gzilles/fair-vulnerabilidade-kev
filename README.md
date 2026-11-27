# Estimativa do fator Vulnerabilidade do FAIR a partir de indicadores de gestão de vulnerabilidades e do catálogo KEV

Código e dados dos experimentos do Trabalho de Conclusão de Curso de **Gustavo Zilles**, orientado pelo **Prof. Dr. Daniel Stefani Marcon**, no Curso Tecnológico em Segurança da Informação da Universidade do Vale do Rio dos Sinos (Unisinos), 2026.

## Objetivo

O trabalho propõe uma função que estima o fator Vulnerabilidade do modelo FAIR como a probabilidade de a exploração de uma vulnerabilidade acontecer antes da sua correção. A função combina três indicadores da gestão de vulnerabilidades da organização com a curva do tempo até a exploração, obtida do catálogo *Known Exploited Vulnerabilities* (KEV) da CISA:

```
V = (1 − c) + c · G(d + h)
```

| Símbolo | Significado |
|---|---|
| `c` | cobertura de varredura: fração dos ativos do inventário verificados |
| `d` | atraso de detecção: mediana dos dias entre a publicação da CVE e a detecção |
| `h` | meia-vida de remediação: mediana dos dias entre a detecção e a correção |
| `G(t)` | fração das vulnerabilidades do KEV exploradas até `t` dias após a publicação |

Este repositório reproduz os dois experimentos do artigo:

- **Experimento 1:** calibração da curva `G(t)` e verificação da sua estabilidade;
- **Experimento 2:** sensibilidade da Vulnerabilidade aos três indicadores, em 27 cenários.

Todos os cálculos são determinísticos: a mesma execução produz sempre os mesmos números.

## Estrutura

| Caminho | Conteúdo |
|---|---|
| `experimentos.py` | Roda os Experimentos 1 e 2 e grava resultados e tabelas |
| `figuras.py` | Gera as figuras do artigo a partir dos resultados |
| `baixar_datas.py` | Opcional: atualiza as datas de publicação para uma versão nova do KEV |
| `dados/known_exploited_vulnerabilities.json` | Catálogo KEV, versão 2026.09.23 (1.721 vulnerabilidades) |
| `dados/datas_publicacao.json` | Data de publicação de cada CVE, extraída da CVE List (CVEProject/cvelistV5) |
| `resultados/` | `resultados.json` com todos os números do artigo e as amostras usadas pelas figuras |
| `tabelas/` | `cenarios.csv` (os 27 cenários) e `tabela_cenarios.tex` (Tabela 3 do artigo) |
| `figuras/` | Figuras em PNG |

## Como rodar

Requer Python 3.10 ou mais novo.

```bash
pip install -r requirements.txt
python experimentos.py
python figuras.py
```

O `experimentos.py` usa apenas os arquivos de `dados/`, sem acesso à internet. O `figuras.py` precisa ser rodado depois dele.

### Saída esperada

```
Catálogo KEV 2026.09.23: 1721 vulnerabilidades (carga inicial de 03/11/2021: 287)
Coortes: 2022-2023 n=296 | 2024 n=160
Coorte principal: 43 negativos + 42 zeros | acompanhamento >= 997 dias | CVEs de 2022 exploradas depois disso: 4.6%

--- Experimento 1 ---
G(0) = 28.7% | mediana = 12 | média = 146 dias
Q1 = 0 | Q3 = 147 | p90 = 562 | máximo = 1615
Sem o dia zero: n = 211, mediana = 52
Weibull k = 0.55 | chance na semana seguinte (dia 1, 30, 180): 14.1%, 5.5%, 2.6%
Coorte 2024: mediana = 11, G(0) = 24.4% | KS (600 dias) = 0.069, p = 0.70
Troca da curva pela de 2024: V muda 0.018 no central, 0.016 em média, 0.038 no máximo (menor efeito de um indicador: 0.05)
Ransomware: n = 72, mediana = 7.5, G(0) = 25.0% | demais: n = 224, mediana = 12.0, G(0) = 29.9% | KS = 0.114, p = 0.44

--- Função proposta, cenário central (c = 0,90, d = 7, h = 30) ---
G(37) = 0.60 (179 de 296) | V = 0.644

--- Experimento 2 ---
V entre 0.50 e 0.82 | piso = 0.287 | central = 0.644
  c: 0.61 a 0.72 (amplitude 0.11)
  d: 0.63 a 0.68 (amplitude 0.05)
  h: 0.59 a 0.76 (amplitude 0.17)
Ganho a partir do central: h 30 -> 10 dias = 0.052 | c 0,90 -> 0,99 = 0.036

Arquivos gravados em resultados/ e tabelas/
```

Se os números baterem, os experimentos estão reproduzidos.

## Dados e decisões de recorte

- **Intervalo até a exploração:** dias entre a data de publicação da CVE (`datePublished` na CVE List) e a data de inclusão no KEV (`dateAdded`). Intervalos negativos, de vulnerabilidades exploradas antes da publicação, são tratados como zero.
- **Curva principal:** as 296 CVEs publicadas em 2022 e 2023. Ficam de fora a carga inicial do catálogo (287 CVEs incluídas em 03/11/2021, cuja data reflete a criação do KEV) e as CVEs de 2025 e 2026, que ainda não tiveram acompanhamento suficiente.
- **Estabilidade:** a curva da coorte principal é trocada pela das 160 CVEs publicadas em 2024, e mede-se a diferença em V nos 27 cenários. Como medida complementar, as duas curvas são comparadas pela estatística de Kolmogorov-Smirnov nos primeiros 600 dias.
- **Grupos de ransomware:** campo `knownRansomwareCampaignUse` do KEV igual a `Known`.
- **Indicadores da organização:** cenários com `c ∈ {0,70; 0,90; 0,99}`, `d ∈ {1; 7; 30}` dias e `h ∈ {10; 30; 100}` dias. Cenário central: `c = 0,90`, `d = 7`, `h = 30`.

Para usar outra versão do KEV, siga as instruções no início do `baixar_datas.py`. Com outra versão, os números mudam.

## Equação, tabela e figuras

| No artigo | Onde no código |
|---|---|
| Eq. (1), `V = (1 − c) + c · G(d + h)` | `V_funcao` em `experimentos.py` |
| Tabela 3, Vulnerabilidade nos 27 cenários | `tabelas/tabela_cenarios.tex` |
| Figura 3, fluxo da metodologia | `figuras/fig_fluxo.png` |
| Figura 4, curva G(t) | `figuras/fig_G_real.png` |
| Figura 5, análises complementares do Experimento 1 | `figuras/fig_exp1_complementar.png` |
| Figura 6, sensibilidade aos indicadores | `figuras/fig_tornado.png` |

As Figuras 1 (taxonomia do FAIR) e 2 (fluxo de seleção dos estudos) não dependem dos dados e não são geradas por este código.

## Fontes dos dados

- CYBERSECURITY AND INFRASTRUCTURE SECURITY AGENCY. *Known Exploited Vulnerabilities Catalog*, versão 2026.09.23. https://www.cisa.gov/known-exploited-vulnerabilities
- CVE PROGRAM. *CVE List V5*. https://github.com/CVEProject/cvelistV5

## Como citar

ZILLES, Gustavo; MARCON, Daniel Stefani. **Estimativa do fator Vulnerabilidade do FAIR a partir de indicadores de gestão de vulnerabilidades e do catálogo KEV**. Trabalho de Conclusão de Curso (Tecnólogo em Segurança da Informação) – Universidade do Vale do Rio dos Sinos, São Leopoldo, 2026.
