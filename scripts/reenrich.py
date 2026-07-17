"""Re-run IP enrichment for the suspect IPs after configuring API keys.

Usage::

    python scripts/reenrich.py

Loads .env, reports which keys are present, clears the stale per-IP cache
(so empty results from a keyless run are discarded), and re-queries every
configured source for the 10 suspect IPs. Writes fresh cache to
``evidence/enrichment/{ip}.json`` and a consolidated CSV.
"""

from __future__ import annotations

import json
import os
from pathlib import Path

from dotenv import load_dotenv

from faro.forensics.enrich import SOURCE_KEYS, CachedEnricher

CACHE_DIR = Path("evidence/enrichment")
#: Discovered suspect IPs are written here by the pipeline (detect.label_clusters).
SUSPECTS_ARTIFACT = Path("evidence/aggregates/suspect_ips.json")


def _load_suspect_ips() -> list[str]:
    """Load the DISCOVERED suspect IPs (from detection) — never a hard-coded list.

    Returns an empty list if the pipeline hasn't produced the discovered set yet
    (ADR-009: no attacker IP is hard-coded anywhere).
    """
    if SUSPECTS_ARTIFACT.exists():
        data = json.loads(SUSPECTS_ARTIFACT.read_text(encoding="utf-8"))
        ips = data.get("suspect_ips") or []
        if ips:
            print(f"IPs suspeitos: {len(ips)} carregados de {SUSPECTS_ARTIFACT} (descobertos pela detecção)")
            return ips
    print("[!] suspect_ips.json não encontrado — processe um dataset primeiro "
          "(TUI Datasets → Process, ou scripts/analyze_dataset.py).")
    return []


def main() -> None:
    load_dotenv()  # pull keys from .env into the environment

    print("Chaves detectadas (.env):")
    any_key = False
    for source, var in SOURCE_KEYS.items():
        present = bool(os.environ.get(var))
        any_key = any_key or present
        print(f"  {source:11} {var:15} {'SET' if present else 'MISSING'}")
    if not any_key:
        print("\n[!] Nenhuma chave encontrada — o enriquecimento sairá vazio.")
        print("    Preencha o .env e rode de novo.")

    suspect_ips = _load_suspect_ips()
    if not suspect_ips:
        return

    # Force fresh queries: drop stale cache for the suspect IPs.
    removed = 0
    for ip in suspect_ips:
        cached = CACHE_DIR / f"{ip}.json"
        if cached.exists():
            cached.unlink()
            removed += 1
    print(f"\nCache limpo: {removed} arquivo(s) removido(s). Reconsultando {len(suspect_ips)} IPs...\n")

    enricher = CachedEnricher(cache_dir=CACHE_DIR)
    df = enricher.enrich_many(
        suspect_ips,
        out_csv=CACHE_DIR / "enrichment_results.csv",
    )

    import polars as pl
    with pl.Config(tbl_cols=-1, fmt_str_lengths=60, tbl_width_chars=200):
        print(df)
    print(f"\nOK — cache regravado em {CACHE_DIR}/ e CSV consolidado em enrichment_results.csv")
    print("Reinicie a API para servir os novos dados; a aba Enrichment da TUI passa a mostrá-los.")


if __name__ == "__main__":
    main()
