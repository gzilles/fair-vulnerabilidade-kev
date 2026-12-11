"""
Gera as figuras do artigo a partir dos resultados do experimentos.py.

Como rodar:   python figuras.py   (depois do experimentos.py)
Saídas:       figuras/fig_fluxo.png              Figura 3, fluxo da metodologia (Seção 4)
              figuras/fig_G_real.png             Figura 4, curva G(t) (Seção 5.1)
              figuras/fig_exp1_complementar.png  Figura 5, análises complementares do Exp. 1 (Seção 5.1)
              figuras/fig_tornado.png            Figura 6, sensibilidade aos indicadores (Seção 5.2)
As Figuras 1 (taxonomia FAIR) e 2 (fluxo de seleção dos estudos) não dependem dos dados.
"""
import json
from pathlib import Path

import numpy as np
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.ticker import FuncFormatter
from matplotlib.patches import Patch, FancyBboxPatch, FancyArrowPatch

BASE = Path(__file__).parent
RES, FIG = BASE / "resultados", BASE / "figuras"
FIG.mkdir(exist_ok=True)

TINTA, TINTA2, GRADE = "#0b0b0b", "#52514e", "#e6e5e0"
AZUL, LARANJA = "#2a78d6", "#eb6834"
plt.rcParams.update({
    "font.family": "DejaVu Serif", "font.size": 9,
    "axes.spines.top": False, "axes.spines.right": False,
    "axes.grid": True, "grid.color": GRADE, "grid.linewidth": 0.6, "axes.axisbelow": True,
    "axes.edgecolor": TINTA2, "xtick.color": TINTA2, "ytick.color": TINTA2,
    "savefig.dpi": 220, "savefig.bbox": "tight", "savefig.facecolor": "white",
})
virgula = lambda casas: FuncFormatter(lambda v, p: f"{v:.{casas}f}".replace(".", ","))

r = json.load(open(RES / "resultados.json", encoding="utf8"))
treino, teste = np.load(RES / "treino.npy"), np.load(RES / "teste.npy")

# ---------------------------------------------------------------- curva G(t)
x = np.unique(np.concatenate([[0], np.logspace(0, 3.3, 500)]))
acumulada = lambda amostra, t: np.searchsorted(np.sort(amostra), t, "right") / len(amostra)

fig, ax = plt.subplots(figsize=(6.2, 3.2))
ax.step(x + 1, acumulada(treino, x), where="post", color=AZUL, lw=2,
        label=f"Publicadas em 2022–2023 (n = {r['n_treino']})")
ax.step(x + 1, acumulada(teste, x), where="post", color=LARANJA, lw=2, ls="--",
        label=f"Publicadas em 2024 (n = {r['n_teste']})")
ax.set_xscale("log")                       # eixo em log: dia +1 para mostrar o dia zero
ax.set_xlim(1, 2000)
ax.set_ylim(0, 1)
marcas = [0, 1, 7, 30, 90, 365, 1000]
ax.set_xticks([m + 1 for m in marcas])
ax.set_xticklabels([str(m) for m in marcas])
ax.minorticks_off()
ax.yaxis.set_major_formatter(FuncFormatter(lambda v, p: f"{v:.0%}"))
ax.set_xlabel("Dias entre a publicação da CVE e a inclusão no KEV (escala logarítmica)")
ax.set_ylabel("Proporção acumulada, G(t)")
g0, med = r["exp1"]["G0_frac_dia_zero"], r["exp1"]["mediana"]
ax.annotate(f"{g0:.1%} no dia da publicação ou antes".replace(".", ","), xy=(1.05, g0), xytext=(1.3, 0.12),
            fontsize=8, color=TINTA, arrowprops=dict(arrowstyle="-", color=TINTA2, lw=0.8))
ax.axhline(0.5, color=TINTA2, lw=0.6, ls=":")
ax.annotate(f"mediana: {med:.0f} dias", xy=(med + 1, 0.5), xytext=(40, 0.42),
            fontsize=8, color=TINTA, arrowprops=dict(arrowstyle="-", color=TINTA2, lw=0.8))
q3, p90 = r["exp1"]["Q3"], r["exp1"]["p90"]
for nivel, dia, texto, y_txt in [(0.75, q3, "terceiro quartil", 0.80), (0.90, p90, "percentil 90", 0.95)]:
    ax.axhline(nivel, color=TINTA2, lw=0.6, ls=":")
    ax.annotate(f"{texto}: {dia:.0f} dias", xy=(dia + 1, nivel), xytext=(4, y_txt),
                fontsize=8, color=TINTA, arrowprops=dict(arrowstyle="-", color=TINTA2, lw=0.8))
ax.legend(fontsize=7.5, frameon=False, loc="lower right")
fig.savefig(FIG / "fig_G_real.png")
plt.close(fig)

# ---------------------------------------------------------------- tornado
base = r["exp2"]["central"]
t = r["exp2"]["tornado"]
itens = [("Atraso de detecção\n(1 a 30 dias)", t["d"]),
         ("Cobertura de varredura\n(0,99 a 0,70)", t["c"]),
         ("Meia-vida de remediação\n(10 a 43 dias)", t["h"])]
itens.sort(key=lambda x: x[1][1] - x[1][0])   # maior amplitude no topo
fig, ax = plt.subplots(figsize=(6.4, 2.5))
for i, (rotulo, (lo, hi)) in enumerate(itens):
    ax.barh(i, lo - base, left=base, height=0.5, color=AZUL, zorder=2)
    ax.barh(i, hi - base, left=base, height=0.5, color=LARANJA, zorder=2)
    ax.text(lo - 0.006, i, f"{lo:.2f}".replace(".", ","), ha="right", va="center", fontsize=8)
    ax.text(hi + 0.006, i, f"{hi:.2f}".replace(".", ","), ha="left", va="center", fontsize=8)
ax.axvline(base, color=TINTA, lw=1)
ax.set_yticks(range(3))
ax.set_yticklabels([rotulo for rotulo, _ in itens])
ax.grid(axis="y", visible=False)
ax.set_xlim(0.55, 0.80)
ax.xaxis.set_major_formatter(virgula(2))
ax.set_xlabel("Vulnerabilidade, V (cenário central: " + f"{base:.2f}".replace(".", ",") + ")")
ax.legend(handles=[Patch(color=AZUL, label="melhor valor"), Patch(color=LARANJA, label="pior valor")],
          fontsize=7.5, frameon=False, loc="lower right")
fig.savefig(FIG / "fig_tornado.png")
plt.close(fig)
print("Figuras da curva e da sensibilidade gravadas em figuras/")

# ---------------------------------------------------------------- fluxo da metodologia
colunas = [
    (2.0, "1. Dados públicos", ["KEV: data de inclusão", "CVE List: data de publicação", "→ curva G(t)"]),
    (6.4, "2. Indicadores", ["Cobertura de varredura (c)", "Atraso de detecção (d)", "Meia-vida de remediação (h)"]),
    (10.8, "3. Função", ["V = (1 − c) + c · G(d + h)", "chance de a exploração", "vir antes da correção"]),
    (15.2, "4. Experimentos", ["1. Calibração de G(t)", "2. Sensibilidade aos", "indicadores (27 cenários)"]),
]
fig, ax = plt.subplots(figsize=(8.6, 2.3), dpi=220)
ax.axis("off"); ax.grid(False)
ax.set_xlim(0, 17.2); ax.set_ylim(0, 4.6)
L, A = 3.9, 3.6
for x, titulo, itens in colunas:
    ax.add_patch(FancyBboxPatch((x - L/2, 0.5), L, A, boxstyle="round,pad=0.03,rounding_size=0.15",
                                fc="white", ec="black", lw=1.0))
    ax.add_patch(FancyBboxPatch((x - L/2, 0.5 + A - 0.95), L, 0.95, boxstyle="round,pad=0.03,rounding_size=0.15",
                                fc="#d9d9d9", ec="black", lw=1.0))
    ax.text(x, 0.5 + A - 0.48, titulo, ha="center", va="center", fontsize=8.5, weight="bold")
    for j, item in enumerate(itens):
        ax.text(x, 0.5 + A - 1.5 - j * 0.72, item, ha="center", va="center", fontsize=6.9)
for a, b in [(2.0, 6.4), (6.4, 10.8), (10.8, 15.2)]:
    ax.add_patch(FancyArrowPatch((a + L/2 + 0.02, 2.3), (b - L/2 - 0.02, 2.3),
                                 arrowstyle="-|>", mutation_scale=12, lw=1.1, color="black"))
fig.savefig(FIG / "fig_fluxo.png")
plt.close(fig)
print("Figura do fluxo gravada em figuras/")

# ------------------------------------------- análises complementares do Exp. 1
rw_sim, rw_nao = np.load(RES / "rw_sim.npy"), np.load(RES / "rw_nao.npy")
sem_zero = treino[treino > 0]
xs = np.unique(np.concatenate([[0], np.logspace(0, 3.3, 800)]))
br = lambda v, c=0: f"{v:.{c}f}".replace(".", ",")

def eixo_dias(ax):
    ax.set_xscale("log"); ax.set_xlim(1, 2000); ax.set_ylim(0, 1)
    marcas = [0, 1, 7, 30, 90, 365, 1000]
    ax.set_xticks([m + 1 for m in marcas]); ax.set_xticklabels([str(m) for m in marcas])
    ax.minorticks_off()
    ax.yaxis.set_major_formatter(FuncFormatter(lambda v, p: f"{v:.0%}"))
    ax.set_xlabel("Dias até a inclusão no KEV (escala log.)")

fig, (a1, a2) = plt.subplots(1, 2, figsize=(6.6, 2.9), sharey=True)
# (a) com e sem o dia zero
a1.step(xs + 1, acumulada(treino, xs), where="post", color=AZUL, lw=2,
        label=f"Todas (n = {len(treino)})")
a1.step(xs + 1, acumulada(sem_zero, xs), where="post", color=LARANJA, lw=2, ls="--",
        label=f"Sem o dia zero (n = {len(sem_zero)})")
for m, c in [(np.median(treino), AZUL), (np.median(sem_zero), LARANJA)]:
    a1.plot([m + 1, m + 1], [0, 0.5], color=c, lw=0.8, ls=":")
    a1.annotate(f"{br(m)} dias", xy=(m + 1, 0.5), xytext=((m + 1) * 0.42, 0.53) if c == AZUL else ((m + 1) * 1.15, 0.42),
                fontsize=7.5, color=c)
a1.axhline(0.5, color=TINTA2, lw=0.6, ls=":")
eixo_dias(a1); a1.set_ylabel("Proporção acumulada")
a1.set_title("(a) Peso das explorações no dia zero", fontsize=9, loc="left")
a1.legend(frameon=False, fontsize=7.5, loc="lower right")

# (b) ransomware x demais, com a distância KS
gs, gn = acumulada(rw_sim, xs), acumulada(rw_nao, xs)
i = np.argmax(np.abs(gs - gn)); D = abs(gs[i] - gn[i])
ks = r["exp1"]["grupos_ransomware"]
a2.step(xs + 1, gs, where="post", color=LARANJA, lw=2, label=f"Ransomware (n = {len(rw_sim)})")
a2.step(xs + 1, gn, where="post", color=AZUL, lw=2, ls="--", label=f"Demais (n = {len(rw_nao)})")
a2.annotate("", xy=(xs[i] + 1, gs[i]), xytext=(xs[i] + 1, gn[i]),
            arrowprops=dict(arrowstyle="<->", color=TINTA, lw=1))
a2.annotate(f"D = {br(ks['KS'], 2)}\np = {br(ks['p_valor'], 2)}", xy=(xs[i] + 1, (gs[i] + gn[i]) / 2),
            xytext=((xs[i] + 1) * 0.16, (gs[i] + gn[i]) / 2 + 0.02), fontsize=7.5, color=TINTA, ha="left")
eixo_dias(a2)
a2.set_title("(b) Ransomware e demais (teste KS)", fontsize=9, loc="left")
a2.legend(frameon=False, fontsize=7.5, loc="lower right")
fig.tight_layout()
fig.savefig(FIG / "fig_exp1_complementar.png")
plt.close(fig)
print("Figura complementar do Experimento 1 gravada em figuras/ (D no gráfico:", round(D, 3), "| D do teste:", round(ks["KS"], 3), ")")
