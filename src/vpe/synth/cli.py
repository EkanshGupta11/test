from pathlib import Path

from vpe.synth.profile import main as generate_profile
from vpe.synth.scenarios import main as generate_scenarios
from vpe.synth.validation import validate_week3_outputs


def main() -> None:
    required_inputs = (
        Path("data/synthetic/cve_enrichment.csv"),
        Path("config/synthetic.yaml"),
        Path("config/product_cve_map.yaml"),
        Path("config/curated_product_cve_map.yaml"),
    )

    missing = [str(path) for path in required_inputs if not path.exists()]
    if missing:
        raise FileNotFoundError("Required synthesis inputs are missing: " + ", ".join(missing))

    print("=== GENERATING WEEK 3 SYNTHETIC DATA ===")
    generate_scenarios()
    print("\n=== VALIDATING WEEK 3 DATASET ===")
    validate_week3_outputs()

    print("\n=== GENERATING WEEK 3 DATA PROFILE ===")
    generate_profile()


if __name__ == "__main__":
    main()
