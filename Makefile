.PHONY: install data train bench plots report test serve all

install:      ## install package + benchmark extras
	pip install -e ".[bench,dev]"

data:         ## download datasets and build train/val/test splits
	bash bench/fetch_data.sh
	python bench/prepare_data.py

train:        ## train both detectors, tune thresholds on validation
	python bench/train.py

bench:        ## run the full red-team benchmark (≈7 min on one CPU core)
	python bench/run_benchmark.py | tee results/benchmark_log.txt

plots:        ## regenerate every chart in docs/assets
	python bench/plots.py
	python bench/make_demo_gif.py

test:
	pytest -q

serve:
	promptshield serve --port 8000

all: data train bench plots test

report:       ## rebuild docs/PromptShield_Report.pdf from docs/REPORT.md
	python bench/build_report_pdf.py
