"""
Experimentos do artigo: Estimativa do fator Vulnerabilidade do FAIR a partir de
indicadores de gestão de vulnerabilidades e do catálogo KEV.

Como rodar:   python experimentos.py
Entradas:     dados/known_exploited_vulnerabilities.json  (KEV, versão 2026.09.23)
              dados/datas_publicacao.json                 (datePublished de cada CVE)
Saídas:       resultados/resultados.json   todos os números do artigo
              tabelas/cenarios.csv         os 27 cenários (abre no Excel)
              tabelas/tabela_cenarios.tex  Tabela 3 do artigo
              resultados/treino.npy, teste.npy, rw_sim.npy, rw_nao.npy
                  (usados pelo figuras.py e pelo figuras_apresentacao.py)

Equações do artigo:
  Eq. 1  T_i = max(0, a_i - p_i)              intervalo entre a publicação e a inclusão no KEV
  Eq. 2  G(t) = (1/n) * soma de 1(T_i <= t)   curva empírica do tempo até a exploração
  Eq. 3  V = (1 - c) + c * G(d + h)           função proposta

Partes do script:
  1. Leitura dos dados e montagem dos conjuntos (Eq. 1)        -> Seção 4.1
  2. Experimento 1: calibração da curva G(t)                   -> Seção 5.1
  3. Função proposta (Eqs. 2 e 3) e exemplo do cenário central -> Seção 4.3
  4. Experimento 2: 27 cenários e sensibilidade                -> Seção 5.2
  5. Estabilidade da curva: efeito em V de trocar o conjunto   -> Seção 5.1
"""
import json
import itertools
import datetime as dt
from pathlib import Path

import numpy as np
from scipy import stats

BASE = Path(__file__).parent
DADOS, RES, TAB = BASE / "dados", BASE / "resultados", BASE / "tabelas"
RES.mkdir(exist_ok=True)
TAB.mkdir(exist_ok=True)


def br(x, casas=2):
    """Formata número com vírgula decimal (padrão do artigo)."""
    return f"{x:.{casas}f}".replace(".", ",")


# =============================================================================
# 1. LEITURA DOS DADOS E CONJUNTOS (Seção 4.1)
# =============================================================================
kev = json.load(open(DADOS / "known_exploited_vulnerabilities.json", encoding="utf8"))
datas = json.load(open(DADOS / "datas_publicacao.json", encoding="utf8"))
COLETA = dt.date.fromisoformat(kev["dateReleased"][:10])      # data da versão do catálogo

publicacao, inclusao, intervalo, ransomware = [], [], [], []
for v in kev["vulnerabilities"]:
    pub = datas.get(v["cveID"], [None])[0]          # datePublished da CVE List
    if not pub:
        raise SystemExit(f"{v['cveID']} sem data de publicação: rode baixar_datas.py de novo")
    p = dt.date.fromisoformat(pub[:10])
    a = dt.date.fromisoformat(v["dateAdded"])        # data de inclusão no KEV
    publicacao.append(p)
    inclusao.append(a)
    intervalo.append((a - p).days)                   # dias entre publicação e inclusão
    ransomware.append(v.get("knownRansomwareCampaignUse") == "Known")  # uso conhecido em ransomware

ano = np.array([p.year for p in publicacao])
T = np.array(intervalo, dtype=float)
RW = np.array(ransomware)
principal = (ano >= 2022) & (ano <= 2023)

# Conjunto principal: CVEs de 2022 e 2023. Isso exclui a carga inicial de 03/11/2021,
# formada por CVEs antigas, e as de 2025 e 2026, que ainda não tiveram tempo de ser exploradas.
# Intervalos negativos (exploradas antes da publicação) viram zero, como na Eq. 1.
treino = np.clip(T[principal], 0, None)
teste = np.clip(T[ano == 2024], 0, None)             # conjunto de validação (estabilidade)


def acompanhamento(ultimo_ano):
    """Dias de acompanhamento garantidos: do fim do ano de publicação até a coleta."""
    return (COLETA - dt.date(ultimo_ano, 12, 31)).days


t2022 = np.clip(T[ano == 2022], 0, None)
r = {
    "catalogo": kev["catalogVersion"],
    "data_coleta": COLETA.isoformat(),
    "n_catalogo": len(kev["vulnerabilities"]),
    "n_carga_inicial_2021_11_03": int(sum(a == dt.date(2021, 11, 3) for a in inclusao)),
    "n_treino": len(treino),
    "n_teste": len(teste),
    "n_negativos_treino": int((T[principal] < 0).sum()),
    "n_zero_treino": int((T[principal] == 0).sum()),
    # Suficiência do acompanhamento: o conjunto principal tem pelo menos este número de dias...
    "acompanhamento_min_dias": acompanhamento(2023),
    # ...e, nas CVEs de 2022 (acompanhadas por mais tempo), quantas explorações vêm depois dele?
    "acompanhamento_min_2022_dias": acompanhamento(2022),
    "frac_2022_apos_acompanhamento": float((t2022 > acompanhamento(2023)).mean()),
}

# =============================================================================
# 2. EXPERIMENTO 1: CALIBRAÇÃO DA CURVA G(t) (Seção 5.1)
# =============================================================================
r["exp1"] = {
    "G0_frac_dia_zero": float((treino == 0).mean()),
    "mediana": float(np.median(treino)),
    "media": float(np.mean(treino)),                 # para justificar o uso da mediana
    "Q1": float(np.percentile(treino, 25)),
    "Q3": float(np.percentile(treino, 75)),
    "p90": float(np.percentile(treino, 90)),
    "maximo": float(treino.max()),
}

# Weibull ajustada só aos intervalos positivos (não comporta a massa no dia zero).
positivos = treino[treino > 0]
k, _, escala = stats.weibull_min.fit(positivos, floc=0)
r["exp1"]["weibull_k"] = float(k)
r["exp1"]["weibull_escala"] = float(escala)
# Leitura da Weibull: chance de uma vulnerabilidade ainda não explorada ser explorada
# na semana seguinte, a partir de 1, 30 e 180 dias após a publicação.
sobrevive = lambda t: np.exp(-(t / escala) ** k)
r["exp1"]["weibull_chance_proxima_semana"] = {
    str(t): float(1 - sobrevive(t + 7) / sobrevive(t)) for t in (1, 30, 180)}

# Estabilidade (medida complementar): KS entre 2022-2023 e 2024, nos primeiros 600 dias.
JANELA = 600
ks = stats.ks_2samp(treino[treino <= JANELA], teste[teste <= JANELA])
r["exp1"]["validacao"] = {
    "KS": float(ks.statistic),
    "p_valor": float(ks.pvalue),
    "mediana_2024": float(np.median(teste)),
    "G0_2024": float((teste == 0).mean()),
}

# Peso do dia zero (Figura 5a): a curva sem as vulnerabilidades exploradas até a publicação.
r["exp1"]["robustez_sem_dia_zero"] = {"n": len(positivos), "mediana": float(np.median(positivos))}

# Grupos (Figura 5b): a curva muda conforme o uso conhecido em campanhas de ransomware?
rw_sim = np.clip(T[principal & RW], 0, None)
rw_nao = np.clip(T[principal & ~RW], 0, None)
ks_rw = stats.ks_2samp(rw_sim, rw_nao)
r["exp1"]["grupos_ransomware"] = {
    "n_ransomware": len(rw_sim), "mediana_ransomware": float(np.median(rw_sim)),
    "G0_ransomware": float((rw_sim == 0).mean()),
    "n_demais": len(rw_nao), "mediana_demais": float(np.median(rw_nao)),
    "G0_demais": float((rw_nao == 0).mean()),
    "KS": float(ks_rw.statistic), "p_valor": float(ks_rw.pvalue),
}

# =============================================================================
# 3. FUNÇÃO PROPOSTA (EQS. 2 E 3) (Seção 4.3)
# =============================================================================
def curva(amostra):
    """Eq. (2), curva empírica G(t): fração das vulnerabilidades exploradas até t dias."""
    ordenada = np.sort(amostra)
    return lambda t: np.searchsorted(ordenada, t, side="right") / len(ordenada)


G = curva(treino)          # curva do conjunto principal, usada em todos os cálculos de V
G_2024 = curva(teste)      # usada só para medir a estabilidade


def V_funcao(c, d, h, G=G):
    """Eq. (3): parcela não varrida + parcela varrida explorada dentro da janela d + h."""
    return (1 - c) + c * G(d + h)


CENTRAL = {"c": 0.90, "d": 7, "h": 30}
janela = CENTRAL["d"] + CENTRAL["h"]
r["exemplo_central"] = {
    "janela_dias": janela,
    "exploradas_ate_a_janela": int((treino <= janela).sum()),   # 179 de 296
    "G_janela": float(G(janela)),
    "V": float(V_funcao(**CENTRAL)),
}

# =============================================================================
# 4. EXPERIMENTO 2: 27 CENÁRIOS E SENSIBILIDADE (Seção 5.2)
# =============================================================================
NIVEIS = {"c": [0.70, 0.90, 0.99], "d": [1, 7, 30], "h": [10, 30, 43]}
cenarios = []
for c, d, h in itertools.product(NIVEIS["c"], NIVEIS["d"], NIVEIS["h"]):
    cenarios.append({"c": c, "d": d, "h": h,
                     "V_funcao": float(V_funcao(c, d, h)),
                     "V_curva_2024": float(V_funcao(c, d, h, G=G_2024))})
vf = [x["V_funcao"] for x in cenarios]
r["exp2"] = {"V_min": min(vf), "V_max": max(vf),
             "piso_organizacao_ideal": float(V_funcao(1.0, 0, 0)),   # c = 1, d = h = 0 -> G(0)
             "central": float(V_funcao(**CENTRAL))}

# Sensibilidade (tornado): varia um indicador por vez a partir do cenário central.
r["exp2"]["tornado"] = {}
for nome, niveis in NIVEIS.items():
    valores = [V_funcao(**{**CENTRAL, nome: n}) for n in niveis]
    r["exp2"]["tornado"][nome] = [float(min(valores)), float(max(valores))]
r["exp2"]["amplitude"] = {nome: hi - lo for nome, (lo, hi) in r["exp2"]["tornado"].items()}

# Ganho de cada melhoria a partir do cenário central (Seção 5.2).
r["exp2"]["ganho_h_30_para_10"] = float(V_funcao(**CENTRAL) - V_funcao(**{**CENTRAL, "h": 10}))
r["exp2"]["ganho_c_090_para_099"] = float(V_funcao(**CENTRAL) - V_funcao(**{**CENTRAL, "c": 0.99}))

# =============================================================================
# 5. ESTABILIDADE DA CURVA: EFEITO EM V DE TROCAR O CONJUNTO (Seção 5.1)
# =============================================================================
# Critério principal: a diferença em V ao trocar a curva de 2022-2023 pela de 2024,
# comparada com o menor efeito de um indicador no Experimento 2.
dif = [abs(x["V_funcao"] - x["V_curva_2024"]) for x in cenarios]
r["estabilidade_V"] = {
    "central": float(abs(V_funcao(**CENTRAL) - V_funcao(**CENTRAL, G=G_2024))),
    "media": float(np.mean(dif)),
    "maxima": float(max(dif)),
    "menor_efeito_indicador": float(min(r["exp2"]["amplitude"].values())),
}

# =============================================================================
# SAÍDAS
# =============================================================================
r["cenarios"] = cenarios
json.dump(r, open(RES / "resultados.json", "w", encoding="utf8"), indent=1, ensure_ascii=False)
np.save(RES / "treino.npy", treino)
np.save(RES / "teste.npy", teste)
np.save(RES / "rw_sim.npy", rw_sim)
np.save(RES / "rw_nao.npy", rw_nao)

# CSV com os 27 cenários (abre no Excel)
with open(TAB / "cenarios.csv", "w", encoding="utf8") as f:
    f.write("c;d;h;V_funcao_eq3;V_com_curva_2024;diferenca\n")
    for x in cenarios:
        f.write(f"{br(x['c'])};{x['d']};{x['h']};{br(x['V_funcao'],3)};{br(x['V_curva_2024'],3)};"
                f"{br(abs(x['V_funcao']-x['V_curva_2024']),3)}\n")

# Tabela 3 (LaTeX): V pela função proposta, em grade
linhas = []
for c in NIVEIS["c"]:
    for j, d in enumerate(NIVEIS["d"]):
        vals = [next(x["V_funcao"] for x in cenarios if (x["c"], x["d"], x["h"]) == (c, d, h)) for h in NIVEIS["h"]]
        rot = br(c) if j == 0 else ""
        dia = "1 dia" if d == 1 else f"{d} dias"
        linhas.append(f"{rot} & {dia} & " + " & ".join(br(v) for v in vals) + r" \\")
    if c != NIVEIS["c"][-1]:
        linhas.append(r"\midrule")
(TAB / "tabela_cenarios.tex").write_text(
    "\\begin{table}[htbp]\n\\caption{Vulnerabilidade nos 27 cenários, pela Eq. (3).}\\label{tab:3}\n"
    "\\centering\\small\n\\begin{tabular}{@{}llccc@{}}\n\\toprule\n"
    " & & \\multicolumn{3}{c}{\\textbf{Meia-vida de remediação (h)}} \\\\\n\\cmidrule(l){3-5}\n"
    "\\textbf{Cobertura (c)} & \\textbf{Detecção (d)} & \\textbf{10 dias} & \\textbf{30 dias} & \\textbf{43 dias} \\\\\n"
    "\\midrule\n" + "\n".join(linhas) + "\n\\bottomrule\n\\end{tabular}\n"
    "\\fonte{elaborada pelo autor (2026).}\n\\end{table}\n", encoding="utf8")

# Resumo na tela
e1, e2, est = r["exp1"], r["exp2"], r["estabilidade_V"]
print(f"Catálogo KEV {r['catalogo']}: {r['n_catalogo']} vulnerabilidades "
      f"(carga inicial de 03/11/2021: {r['n_carga_inicial_2021_11_03']})")
print(f"Conjuntos: 2022-2023 n={r['n_treino']} | 2024 n={r['n_teste']}")
print(f"Conjunto principal: {r['n_negativos_treino']} negativos + {r['n_zero_treino']} zeros | "
      f"acompanhamento >= {r['acompanhamento_min_dias']} dias | "
      f"CVEs de 2022 exploradas depois disso: {r['frac_2022_apos_acompanhamento']:.1%}")
print("\n--- Experimento 1 ---")
print(f"G(0) = {e1['G0_frac_dia_zero']:.1%} | mediana = {e1['mediana']:.0f} | média = {e1['media']:.0f} dias")
print(f"Q1 = {e1['Q1']:.0f} | Q3 = {e1['Q3']:.0f} | p90 = {e1['p90']:.0f} | máximo = {e1['maximo']:.0f}")
print(f"Sem o dia zero: n = {e1['robustez_sem_dia_zero']['n']}, mediana = {e1['robustez_sem_dia_zero']['mediana']:.0f}")
print(f"Weibull k = {e1['weibull_k']:.2f} | chance na semana seguinte (dia 1, 30, 180): "
      + ", ".join(f"{v:.1%}" for v in e1["weibull_chance_proxima_semana"].values()))
v = e1["validacao"]
print(f"Conjunto 2024: mediana = {v['mediana_2024']:.0f}, G(0) = {v['G0_2024']:.1%} | "
      f"KS (600 dias) = {v['KS']:.3f}, p = {v['p_valor']:.2f}")
print(f"Troca da curva pela de 2024: V muda {est['central']:.3f} no central, "
      f"{est['media']:.3f} em média, {est['maxima']:.3f} no máximo "
      f"(menor efeito de um indicador: {est['menor_efeito_indicador']:.2f})")
g = e1["grupos_ransomware"]
print(f"Ransomware: n = {g['n_ransomware']}, mediana = {g['mediana_ransomware']:.1f}, G(0) = {g['G0_ransomware']:.1%} | "
      f"demais: n = {g['n_demais']}, mediana = {g['mediana_demais']:.1f}, G(0) = {g['G0_demais']:.1%} | "
      f"KS = {g['KS']:.3f}, p = {g['p_valor']:.2f}")
x = r["exemplo_central"]
print(f"\n--- Função proposta, cenário central (c = 0,90, d = 7, h = 30) ---")
print(f"G({x['janela_dias']}) = {x['G_janela']:.2f} ({x['exploradas_ate_a_janela']} de {r['n_treino']}) | V = {x['V']:.3f}")
print("\n--- Experimento 2 ---")
print(f"V entre {e2['V_min']:.2f} e {e2['V_max']:.2f} | piso = {e2['piso_organizacao_ideal']:.3f} | central = {e2['central']:.3f}")
for nome, (lo, hi) in e2["tornado"].items():
    print(f"  {nome}: {lo:.2f} a {hi:.2f} (amplitude {hi - lo:.2f})")
print(f"Ganho a partir do central: h 30 -> 10 dias = {e2['ganho_h_30_para_10']:.3f} | "
      f"c 0,90 -> 0,99 = {e2['ganho_c_090_para_099']:.3f}")
print("\nArquivos gravados em resultados/ e tabelas/")
