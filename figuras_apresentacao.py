"""
Gera as figuras dos slides da apresentação a partir dos resultados do experimentos.py.

Como rodar:   python figuras_apresentacao.py   (depois do experimentos.py)
Entradas:     resultados/treino.npy            conjunto principal, CVEs de 2022 e 2023
              resultados/teste.npy             conjunto de validação, CVEs de 2024
              resultados/rw_sim.npy, rw_nao.npy  conjunto principal, com e sem uso em ransomware
Saídas, em figuras/apresentacao/:
              slide_curva_G.png             slide 8, curva G(t) (Eq. 2)
              slide_estabilidade.png        slide 12, curvas de 2022-2023 e de 2024
              slide_cenarios.png            slide 13, Vulnerabilidade nos 27 cenários (Eq. 3)
              slide_sensibilidade.png       slide 14, sensibilidade a cada indicador
              slide_apoio_dia_zero.png      slide 24 (apoio), curva com e sem o dia zero
              slide_apoio_ransomware.png    slide 25 (apoio), ransomware e demais

As figuras têm o tamanho e a letra de um slide 16:9. As figuras do artigo,
em outro tamanho, são geradas pelo figuras.py.
"""
import itertools
from pathlib import Path

import numpy as np
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib import font_manager
from matplotlib.lines import Line2D
from matplotlib.ticker import FixedLocator, FuncFormatter, NullLocator
from scipy import stats

BASE = Path(__file__).parent
RES = BASE / "resultados"
SAIDA = BASE / "figuras" / "apresentacao"
SAIDA.mkdir(parents=True, exist_ok=True)

# Estilo dos slides: fonte Roboto, se estiver instalada (senão, DejaVu Sans), e letra grande.
instaladas = {f.name for f in font_manager.fontManager.ttflist}
plt.rcParams.update({
    "font.family": "sans-serif",
    "font.sans-serif": ["Roboto", "DejaVu Sans"] if "Roboto" in instaladas else ["DejaVu Sans"],
    "font.size": 22, "axes.labelsize": 22, "axes.titlesize": 22, "axes.titlelocation": "left",
    "legend.fontsize": 20, "legend.frameon": False,
    "xtick.labelsize": 18, "ytick.labelsize": 18,
    "xtick.major.size": 3, "ytick.major.size": 3, "xtick.major.width": 0.6, "ytick.major.width": 0.6,
    "axes.linewidth": 0.6, "patch.linewidth": 0.6,
    "axes.spines.top": False, "axes.spines.right": False,
    "savefig.dpi": 300, "savefig.bbox": "tight",
})
AZUL, LARANJA, LARANJA_TEXTO = "#20409A", "#D9622B", "#B4501F"
TINTA, CINZA, CLARO = "#1F2937", "#5A6577", "#C9D2EA"


def br(v, casas=2):
    """Número com vírgula decimal, como no artigo."""
    return f"{v:.{casas}f}".replace(".", ",")


def milhar(v):
    """Número inteiro com ponto de milhar."""
    return f"{int(round(v)):,}".replace(",", ".")


def G(amostra, t):
    """Eq. (2), curva empírica G(t): proporção das vulnerabilidades exploradas até t dias."""
    ordenada = np.sort(amostra)
    return np.searchsorted(ordenada, t, side="right") / len(ordenada)


def V(c, d, h, amostra):
    """Eq. (3), função proposta: V = (1 - c) + c * G(d + h)."""
    return (1 - c) + c * G(amostra, d + h)


def eixo_dias(ax, xmax=2000):
    """Eixo de dias em escala logarítmica simétrica, linear entre 0 e 1 dia, para mostrar o dia zero."""
    ax.set_xscale("symlog", linthresh=1, linscale=0.5)
    ax.set_xlim(-0.3, xmax)
    ax.xaxis.set_major_locator(FixedLocator([0, 1, 7, 30, 90, 365, 1000]))
    ax.xaxis.set_major_formatter(FuncFormatter(lambda v, p: milhar(v)))
    ax.xaxis.set_minor_locator(NullLocator())
    ax.set_ylim(0, 1.05)
    ax.yaxis.set_major_locator(FixedLocator([0, 0.25, 0.5, 0.75, 1]))
    ax.yaxis.set_major_formatter(FuncFormatter(lambda v, p: "0" if v == 0 else "1" if v == 1 else br(v)))
    ax.set_xlabel("Dias desde a publicação da CVE (escala log.)")
    ax.set_ylabel("Proporção explorada, G(t)")


def salvar(fig, nome):
    fig.savefig(SAIDA / nome)
    plt.close(fig)
    print("Figura gravada:", f"figuras/apresentacao/{nome}")


# Dados e cenários
treino = np.load(RES / "treino.npy")
teste = np.load(RES / "teste.npy")
rw_sim = np.load(RES / "rw_sim.npy")
rw_nao = np.load(RES / "rw_nao.npy")
positivos = treino[treino > 0]

NIVEIS = {"c": [0.70, 0.90, 0.99], "d": [1, 7, 30], "h": [10, 30, 43]}   # Tabela 2 do artigo
CENTRAL = {"c": 0.90, "d": 7, "h": 30}
cenarios = [(c, d, h, V(c, d, h, treino)) for c, d, h in itertools.product(NIVEIS["c"], NIVEIS["d"], NIVEIS["h"])]
valores = np.array([x[3] for x in cenarios])
vc = V(**CENTRAL, amostra=treino)
tornado = {k: [V(**{**CENTRAL, k: n}, amostra=treino) for n in NIVEIS[k]] for k in NIVEIS}
t = np.arange(0, 2001)
t600 = np.arange(0, 601)
g0, g37 = G(treino, 0), G(treino, 37)

# ---------------------------------------------------------------- slide 8: curva G(t)
# Curva do conjunto principal, em degraus, com G(0), a mediana e G(37), a janela d + h do cenário central.
fig, ax = plt.subplots(figsize=(7.5, 4.2))
ax.step(t, G(treino, t), where="post", color=AZUL, lw=3.2, zorder=3)
eixo_dias(ax)
ax.plot([0], [g0], "o", ms=11, color=AZUL, zorder=4)
ax.annotate(f"{br(g0, 3)} no dia 0", xy=(0, g0), xytext=(5, 0.13), fontsize=20, color=TINTA, va="center",
            arrowprops=dict(arrowstyle="-", color=CINZA, lw=1.4, shrinkA=4, shrinkB=7))
ax.plot([-0.3, 12], [0.5, 0.5], ls=":", color=CINZA, lw=1.8, zorder=2)
ax.plot([12], [0.5], "o", ms=11, color=AZUL, zorder=4)
ax.annotate("mediana: 12 dias", xy=(12, 0.5), xytext=(0.15, 0.68), fontsize=20, color=TINTA, va="center",
            arrowprops=dict(arrowstyle="-", color=CINZA, lw=1.4, shrinkA=4, shrinkB=7))
ax.plot([37], [g37], "o", ms=12, mfc="white", mec=LARANJA, mew=3.2, zorder=5)
ax.annotate(f"G(37) = {br(g37)}", xy=(37, g37), xytext=(1.6, 0.9), fontsize=20, color=TINTA, va="center",
            arrowprops=dict(arrowstyle="-", color=CINZA, lw=1.4, shrinkA=4, shrinkB=8))
salvar(fig, "slide_curva_G.png")

# ---------------------------------------------------------------- slide 12: estabilidade
# Curvas do conjunto principal (até 2.000 dias) e do de validação (até 600 dias, acompanhados por todas as CVEs de 2024).
fig, ax = plt.subplots(figsize=(7.5, 4.2))
ax.step(t, G(treino, t), where="post", color=AZUL, lw=3.2, zorder=3, label=f"2022–2023 (n = {len(treino)})")
ax.step(t600, G(teste, t600), where="post", color=LARANJA, lw=3.2, ls=(0, (3, 1.6)), zorder=4,
        label=f"2024 (n = {len(teste)})")
eixo_dias(ax)
ax.plot([600, 600], [0, 1.0], color=CINZA, lw=1.6, ls=":", zorder=2)
ax.text(560, 0.40, "comparação\naté 600 dias", ha="right", va="center", fontsize=20, color=TINTA)
ax.legend(loc="upper left", handlelength=2.4, borderaxespad=0.2)
salvar(fig, "slide_estabilidade.png")

# ---------------------------------------------------------------- slide 13: 27 cenários
# Cada linha reúne os 9 cenários de uma cobertura (d e h variam); a faixa clara vai do menor ao maior V.
# A linha tracejada é o piso G(0), o valor de V com c = 1, d = 0 e h = 0.
linha = {0.70: 2, 0.90: 1, 0.99: 0}
fig, ax = plt.subplots(figsize=(7.6, 3.9))
for c, y in linha.items():
    vs = [v for cc, d, h, v in cenarios if cc == c]
    ax.plot([min(vs), max(vs)], [y, y], color=CLARO, lw=16, solid_capstyle="round", zorder=2)
    ax.plot(vs, [y] * len(vs), "|", ms=30, mew=3.2, color=AZUL, zorder=3)
ax.plot([vc], [linha[0.90]], "D", ms=17, mfc="white", mec=LARANJA, mew=3.2, zorder=4)
ax.plot([g0, g0], [-0.85, 2.35], color=LARANJA, lw=2.2, ls=(0, (4, 2)), zorder=1)
ax.text(g0 + 0.012, 2.62, f"piso: G(0) = {br(g0)}", ha="left", va="center", fontsize=20, color=TINTA)
ax.annotate(f"melhor: {br(valores.min())}", xy=(valores.min(), 0), xytext=(valores.min() - 0.03, -0.58),
            ha="center", va="center", fontsize=20, color=TINTA,
            arrowprops=dict(arrowstyle="-", color=CINZA, lw=1.4, shrinkA=3, shrinkB=10))
ax.annotate(f"pior: {br(valores.max())}", xy=(valores.max(), 2), xytext=(valores.max() - 0.035, 2.62),
            ha="center", va="center", fontsize=20, color=TINTA,
            arrowprops=dict(arrowstyle="-", color=CINZA, lw=1.4, shrinkA=3, shrinkB=10))
ax.set_yticks([0, 1, 2])
ax.set_yticklabels(["c = 0,99", "c = 0,90", "c = 0,70"])
ax.tick_params(axis="y", length=0)
ax.set_ylim(-0.85, 2.95)
ax.set_xlim(0.25, 0.83)
ax.xaxis.set_major_locator(FixedLocator([0.3, 0.4, 0.5, 0.6, 0.7, 0.8]))
ax.xaxis.set_major_formatter(FuncFormatter(lambda v, p: br(v, 1)))
ax.grid(axis="x", color="#E3E7F1", lw=1.2, zorder=0)
ax.set_axisbelow(True)
ax.spines["left"].set_visible(False)
ax.set_xlabel("Vulnerabilidade, V")
ax.legend(handles=[Line2D([], [], marker="|", ms=22, mew=3.2, color=AZUL, ls="none", label="um cenário"),
                   Line2D([], [], marker="D", ms=13, mfc="white", mec=LARANJA, mew=3, ls="none",
                          label=f"central: {br(vc)}")],
          loc="upper left", bbox_to_anchor=(0.09, 0.80), handletextpad=0.4, borderaxespad=0)
salvar(fig, "slide_cenarios.png")

# ---------------------------------------------------------------- slide 14: sensibilidade
# A partir do cenário central, cada indicador percorre os seus três níveis, com os outros dois fixos.
# A barra vai do V no melhor nível (azul) ao V no pior nível (laranja); a linha vertical é o cenário central.
itens = [("Cobertura (c)\n0,99 a 0,70", "c"), ("Meia-vida (h)\n10 a 43 dias", "h"), ("Atraso (d)\n1 a 30 dias", "d")]
fig, ax = plt.subplots(figsize=(7.6, 3.6))
for j, (rotulo, k) in enumerate(itens):
    y = len(itens) - 1 - j
    lo, hi = min(tornado[k]), max(tornado[k])
    ax.barh(y, lo - vc, left=vc, height=0.56, color=AZUL, zorder=3)
    ax.barh(y, hi - vc, left=vc, height=0.56, color=LARANJA, zorder=3)
    ax.text(lo - 0.004, y, br(lo), ha="right", va="center", fontsize=20, color=TINTA)
    ax.text(hi + 0.004, y, br(hi), ha="left", va="center", fontsize=20, color=TINTA)
ax.plot([vc, vc], [-0.45, 2.45], color=TINTA, lw=1.6, zorder=4)
ax.text(vc - 0.005, 2.72, "melhor nível", ha="right", va="center", fontsize=20, color=AZUL)
ax.text(vc + 0.005, 2.72, "pior nível", ha="left", va="center", fontsize=20, color=LARANJA_TEXTO)
ax.set_yticks(range(len(itens)))
ax.set_yticklabels([rotulo for rotulo, _ in itens][::-1])
ax.tick_params(axis="y", length=0)
ax.spines["left"].set_visible(False)
ax.set_xlim(0.54, 0.78)
ax.set_ylim(-0.6, 3.0)
ax.xaxis.set_major_locator(FixedLocator([0.55, 0.60, 0.65, 0.70, 0.75]))
ax.xaxis.set_major_formatter(FuncFormatter(lambda v, p: br(v)))
ax.set_xlabel(f"Vulnerabilidade, V (cenário central: {br(vc)})")
salvar(fig, "slide_sensibilidade.png")

# ---------------------------------------------------------------- slide 24 (apoio): com e sem o dia zero
# Curva do conjunto principal com todas as vulnerabilidades e só com as de intervalo positivo; pontos nas medianas.
fig, ax = plt.subplots(figsize=(7.5, 4.2))
ax.step(t, G(treino, t), where="post", color=AZUL, lw=3.2, zorder=3, label=f"todas (n = {len(treino)})")
ax.step(t, G(positivos, t), where="post", color=LARANJA, lw=3.2, ls=(0, (3, 1.6)), zorder=4,
        label=f"sem o dia 0 (n = {len(positivos)})")
ax.plot([-0.3, 2000], [0.5, 0.5], color=CINZA, lw=1.2, ls=":", zorder=1)
m_todas, m_pos = np.median(treino), np.median(positivos)
ax.plot([m_todas], [0.5], "o", ms=11, color=AZUL, zorder=5)
ax.plot([m_pos], [0.5], "o", ms=11, color=LARANJA, zorder=5)
ax.annotate(f"mediana: {milhar(m_todas)} dias", xy=(m_todas, 0.5), xytext=(0.2, 0.60), fontsize=20, color=TINTA,
            va="center", ha="left", arrowprops=dict(arrowstyle="-", color=CINZA, lw=1.4, shrinkA=4, shrinkB=7))
ax.annotate(f"{milhar(m_pos)} dias", xy=(m_pos, 0.5), xytext=(260, 0.30), fontsize=20, color=TINTA,
            va="center", ha="center", arrowprops=dict(arrowstyle="-", color=CINZA, lw=1.4, shrinkA=4, shrinkB=7))
eixo_dias(ax)
ax.legend(loc="upper left", handlelength=2.4, borderaxespad=0.2)
salvar(fig, "slide_apoio_dia_zero.png")

# ---------------------------------------------------------------- slide 25 (apoio): ransomware e demais
# A seta marca a maior distância vertical entre as curvas; D e p vêm do teste de Kolmogorov-Smirnov.
g_sim, g_nao = G(rw_sim, t), G(rw_nao, t)
ik = int(np.argmax(np.abs(g_sim - g_nao)))
ks = stats.ks_2samp(rw_sim, rw_nao)
fig, ax = plt.subplots(figsize=(7.5, 4.2))
ax.step(t, g_sim, where="post", color=LARANJA, lw=3.2, zorder=4, label=f"ransomware (n = {len(rw_sim)})")
ax.step(t, g_nao, where="post", color=AZUL, lw=3.2, ls=(0, (3, 1.6)), zorder=3, label=f"demais (n = {len(rw_nao)})")
ax.annotate("", xy=(t[ik], g_sim[ik]), xytext=(t[ik], g_nao[ik]),
            arrowprops=dict(arrowstyle="<->", color=TINTA, lw=1.8, shrinkA=0, shrinkB=0))
ax.annotate(f"D = {br(ks.statistic)}\np = {br(ks.pvalue)}", xy=(t[ik], (g_sim[ik] + g_nao[ik]) / 2),
            xytext=(t[ik], 0.32), ha="center", va="center", fontsize=20, color=TINTA,
            arrowprops=dict(arrowstyle="-", color=CINZA, lw=1.4, shrinkA=4, shrinkB=6))
eixo_dias(ax)
ax.legend(loc="upper left", handlelength=2.4, borderaxespad=0.2)
salvar(fig, "slide_apoio_ransomware.png")

print(f"V nos 27 cenários: de {br(valores.min())} a {br(valores.max())} | central = {br(vc, 3)} | piso = {br(g0, 3)}")
print(f"Ransomware e demais: D = {ks.statistic:.3f}, p = {ks.pvalue:.2f}, maior distância no dia {int(t[ik])}")
