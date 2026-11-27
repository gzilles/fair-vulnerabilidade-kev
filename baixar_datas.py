"""
OPCIONAL - só para atualizar os dados com uma versão nova do KEV.
Os experimentos do artigo usam os arquivos já salvos em dados/ (KEV 2026.09.23).

Passos para atualizar:
  1. Baixar o catálogo novo em
     https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json
     e salvar em dados/known_exploited_vulnerabilities.json
  2. Rodar:  python baixar_datas.py   (precisa de internet, leva alguns minutos)
  3. Rodar de novo o experimentos.py e o figuras.py
Atenção: com outra versão do KEV os números mudam e o artigo precisa ser atualizado.
"""
import json
import urllib.request
import concurrent.futures as cf
from pathlib import Path

DADOS = Path(__file__).parent / "dados"
kev = json.load(open(DADOS / "known_exploited_vulnerabilities.json", encoding="utf8"))["vulnerabilities"]


def url(cve):
    """Endereço do registro da CVE no repositório oficial CVEProject/cvelistV5."""
    _, ano, num = cve.split("-")
    return f"https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/{ano}/{int(num)//1000}xxx/{cve}.json"


def buscar(cve):
    try:
        with urllib.request.urlopen(url(cve), timeout=30) as resp:
            meta = json.load(resp)["cveMetadata"]
            return cve, meta.get("datePublished"), meta.get("dateReserved")
    except Exception as erro:
        return cve, None, str(erro)[:60]


saida = {}
with cf.ThreadPoolExecutor(16) as ex:
    for cve, publicada, reservada in ex.map(buscar, [v["cveID"] for v in kev]):
        if publicada is None:
            raise SystemExit(f"Falha ao baixar {cve}: {reservada}. Rode o script de novo.")
        saida[cve] = (publicada, reservada)
json.dump(saida, open(DADOS / "datas_publicacao.json", "w", encoding="utf8"))
print(f"{len(saida)} CVEs consultadas, {sum(1 for v in saida.values() if v[0])} com data de publicação")
