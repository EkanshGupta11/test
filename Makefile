.PHONY: setup test lint synth enrich score run-api run-ui exports validate perf expert-sample

setup:
	python -m pip install -e ".[dev]"

test:
	python -m pytest -v

lint:
	python -m ruff check .

synth:
	python -m vpe.synth.cli

enrich:
	python -m vpe.enrich.cli --input $(INPUT) --output $(OUTPUT)

score:
	python -m vpe.scoring.cli --assets data/synthetic/assets.csv --findings data/synthetic/findings.csv --enrichment data/synthetic/cve_enrichment.csv --output data/synthetic/ranked_findings.csv

run-api:
	python -m uvicorn vpe.api.main:app --host 0.0.0.0 --port 8000

run-ui:
	python -m streamlit run src/vpe/ui/dashboard.py --server.port 8501

exports: score
	python -c "from pathlib import Path; import pandas as pd; from vpe.reports.exports import export_csv, export_json, export_html; from vpe.reports.summary import executive_summary, cvss_only_baseline_urgent; df=pd.read_csv('data/synthetic/ranked_findings.csv'); s=executive_summary(df, cvss_only_baseline_urgent(df)); export_json(df, 'data/synthetic/ranked_findings.json', s); export_html(df, 'data/synthetic/ranked_report.html', s); print('exports written')"

validate:
	python -m vpe.validation.experiments

perf:
	python -c "from vpe.validation.performance import benchmark_scoring, write_performance_report; r=benchmark_scoring(); write_performance_report(r); print(r)"

expert-sample:
	python -c "from vpe.validation.expert_sample import export_expert_sample; export_expert_sample(); print('wrote data/synthetic/validation/expert_review_sample.csv')"
