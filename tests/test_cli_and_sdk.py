"""CLI ergonomics (`init`, `--db` alias, `CTRLZ_*` envvars, `demo`) and public Python SDK tests."""

from pathlib import Path

from click.testing import CliRunner

import ctrlz
from ctrlz.cli.main import cli


def test_public_python_sdk_exports(tmp_path: Path):
    assert hasattr(ctrlz, "__version__")
    for sym in (
        "CtrlZEngine",
        "SQLiteConnector",
        "PostgresConnector",
        "AuditJournal",
        "PolicyConfig",
        "ConflictPolicy",
        "SQLAnalyzer",
    ):
        assert hasattr(ctrlz, sym)

    import sqlite3

    db = tmp_path / "sdk.db"
    c = sqlite3.connect(str(db))
    c.execute("CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT)")
    c.commit()
    c.close()

    engine = ctrlz.CtrlZEngine(ctrlz.SQLiteConnector(db), ctrlz.AuditJournal(tmp_path / "journal.db"))
    ins = engine.execute("INSERT INTO notes VALUES (1, 'hello')", run_id="sdk_run")
    assert ins.status == "EXECUTED"
    rb = engine.undo_run("sdk_run", conflict_policy=ctrlz.ConflictPolicy.ABORT)
    assert rb.status == "ROLLED_BACK"
    assert rb.restored_rows == 1


def test_cli_init_db_alias_envvars_and_demo(tmp_path: Path, monkeypatch):
    runner = CliRunner()
    monkeypatch.chdir(tmp_path)
    root = tmp_path
    res_init = runner.invoke(cli, ["init", "--dialect", "sqlite", "--db", str(root / "app.db")])
    assert res_init.exit_code == 0, res_init.output
    assert (root / "ctrlz.toml").exists()
    assert "CTRLZ_DSN" in res_init.output
    assert "claude mcp add" in res_init.output

    import sqlite3

    db = root / "app.db"
    c = sqlite3.connect(str(db))
    c.execute("CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT)")
    c.execute("INSERT INTO items VALUES (1, 'alpha')")
    c.commit()
    c.close()

    j = root / "j.db"
    # Test --db alias works instead of --dsn
    r_alias = runner.invoke(cli, ["query", "--db", str(db), "--journal", str(j), "DELETE FROM items WHERE id = 1"])
    assert r_alias.exit_code == 0, r_alias.output
    assert '"EXECUTED"' in r_alias.output

    # Test CTRLZ_DSN and CTRLZ_JOURNAL environment variable fallback
    env = {"CTRLZ_DSN": str(db), "CTRLZ_JOURNAL": str(j)}
    r_env = runner.invoke(cli, ["query", "SELECT COUNT(*) AS c FROM items"], env=env)
    assert r_env.exit_code == 0, r_env.output
    assert '"c": 0' in r_env.output

    r_hist = runner.invoke(cli, ["history"], env=env)
    assert r_hist.exit_code == 0, r_hist.output
    assert '"write_count": 1' in r_hist.output

    # Automated demo passes cleanly
    r_demo = runner.invoke(cli, ["demo"])
    assert r_demo.exit_code == 0, r_demo.output
    assert "Demo passed 100%!" in r_demo.output
