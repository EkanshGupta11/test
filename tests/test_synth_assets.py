import shutil
from collections import Counter
from pathlib import Path

from vpe.synth.assets import generate_assets

CONFIG_PATH = Path("config/synthetic.yaml")


def test_generates_expected_asset_counts(tmp_path):
    config_path = tmp_path / "synthetic.yaml"
    shutil.copy(CONFIG_PATH, config_path)

    assets = generate_assets(
        config_path=config_path,
        output_path=tmp_path / "assets.csv",
    )

    assert len(assets) == 1000

    type_counts = Counter(asset.asset_class for asset in assets)
    assert type_counts == {"IT": 600, "OT": 400}

    sector_counts = Counter(asset.sector for asset in assets)
    assert sector_counts == {
        "power_utility": 500,
        "banking": 500,
    }


def test_each_site_has_expected_asset_count(tmp_path):
    config_path = tmp_path / "synthetic.yaml"
    shutil.copy(CONFIG_PATH, config_path)

    assets = generate_assets(
        config_path=config_path,
        output_path=tmp_path / "assets.csv",
    )

    site_counts = Counter((asset.sector, asset.site_id) for asset in assets)

    assert len(site_counts) == 10
    assert set(site_counts.values()) == {100}


def test_all_purdue_levels_are_represented(tmp_path):
    config_path = tmp_path / "synthetic.yaml"
    shutil.copy(CONFIG_PATH, config_path)

    assets = generate_assets(
        config_path=config_path,
        output_path=tmp_path / "assets.csv",
    )

    levels = {asset.purdue_level for asset in assets}

    assert levels == {0, 1, 2, 3, 4, 5}

    ot_assets = [asset for asset in assets if asset.asset_class == "OT"]
    it_assets = [asset for asset in assets if asset.asset_class == "IT"]

    assert all(asset.purdue_level in {0, 1, 2, 3, 4} for asset in ot_assets)
    assert all(asset.purdue_level in {4, 5} for asset in it_assets)


def test_generation_is_reproducible(tmp_path):
    config_path = tmp_path / "synthetic.yaml"
    shutil.copy(CONFIG_PATH, config_path)

    first = generate_assets(
        config_path=config_path,
        output_path=tmp_path / "first.csv",
    )
    second = generate_assets(
        config_path=config_path,
        output_path=tmp_path / "second.csv",
    )

    assert [asset.model_dump() for asset in first] == [asset.model_dump() for asset in second]


def test_asset_csv_is_created(tmp_path):
    config_path = tmp_path / "synthetic.yaml"
    shutil.copy(CONFIG_PATH, config_path)
    output_path = tmp_path / "assets.csv"

    generate_assets(config_path=config_path, output_path=output_path)

    assert output_path.exists()
    assert output_path.stat().st_size > 0


def test_generated_assets_include_formal_inventory_fields(tmp_path):
    assets = generate_assets(
        config_path=CONFIG_PATH,
        output_path=tmp_path / "assets.csv",
    )

    assert all(asset.asset_class in {"IT", "OT"} for asset in assets)
    assert all(asset.asset_type not in {"IT", "OT"} for asset in assets)
    assert all(asset.patchable is not None for asset in assets)
    assert all(asset.owner for asset in assets)
    assert all(isinstance(asset.existing_controls, list) for asset in assets)

    ot_assets = [asset for asset in assets if asset.asset_class == "OT"]
    assert len(ot_assets) == 400
    assert all(asset.next_maintenance_window is not None for asset in ot_assets)
