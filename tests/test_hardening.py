"""Regression tests for awrecover atomic swap rollback, repeat restores, and remote hardening."""

from __future__ import annotations

import io
import os
import tarfile
from pathlib import Path

import pytest

import awrecover
from awrecover import remote
from awrecover.store import RecoverError


def test_repeat_restore_in_same_process_does_not_collide_on_replaced_dir(tmp_path: Path) -> None:
    work = tmp_path / "work"
    work.mkdir()
    (work / "state.txt").write_text("v1", encoding="utf-8")
    store = tmp_path / "store"
    awrecover.snapshot(work, store, "snap-a")

    (work / "state.txt").write_text("v2", encoding="utf-8")
    r1 = awrecover.restore(store, "snap-a", work)
    assert r1["replaced"] is not None and Path(r1["replaced"]).is_dir()

    (work / "state.txt").write_text("v3", encoding="utf-8")
    r2 = awrecover.restore(store, "snap-a", work)
    assert r2["replaced"] is not None and Path(r2["replaced"]).is_dir()
    assert r2["replaced"] != r1["replaced"]
    assert (work / "state.txt").read_text(encoding="utf-8") == "v1"


def test_restore_rolls_back_previous_tree_if_final_swap_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    work = tmp_path / "work"
    work.mkdir()
    (work / "data.txt").write_text("snap-v1", encoding="utf-8")
    store = tmp_path / "store"
    awrecover.snapshot(work, store, "s1")

    (work / "data.txt").write_text("live-v2", encoding="utf-8")

    real_replace = os.replace
    calls = {"n": 0}

    def fail_second_replace(src, dst):
        calls["n"] += 1
        if calls["n"] == 2:
            raise OSError("simulated swap failure")
        return real_replace(src, dst)

    monkeypatch.setattr(awrecover.store.os, "replace", fail_second_replace)
    with pytest.raises(OSError, match="simulated swap failure"):
        awrecover.restore(store, "s1", work)
    assert (work / "data.txt").read_text(encoding="utf-8") == "live-v2"


def test_empty_sealed_incremental_snapshot_leaves_no_orphan_manifest(tmp_path: Path) -> None:
    import awseal

    empty = tmp_path / "empty"
    empty.mkdir()
    store = tmp_path / "store"
    key = tmp_path / "k.key"
    awseal.keygen(key)

    with pytest.raises(RecoverError, match="no files"):
        awrecover.snapshot(empty, store, "empty-sealed", incremental=True, seal=True, key_path=key)
    assert not (store / "empty-sealed.awtree.json").exists()


def test_remote_rejects_traversal_labels_and_symlinks_and_redacts_tokens(tmp_path: Path) -> None:
    store = tmp_path / "store"
    for bad in ("../evil", "a/b", ".hidden", "..", "x\x00y"):
        with pytest.raises(remote.RemoteError):
            remote.push(store, bad, "https://example.invalid/r.git", "passphrase123")
        with pytest.raises(remote.RemoteError):
            remote.pull("https://example.invalid/r.git", bad, store, "passphrase123")

    # _unpack refuses non-regular members (symlinks)
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for name in ("lbl.tar.gz", "lbl.awshare.json"):
            data = b"{}"
            ti = tarfile.TarInfo(name)
            ti.size = len(data)
            tf.addfile(ti, io.BytesIO(data))
        sym = tarfile.TarInfo("evil")
        sym.type = tarfile.SYMTYPE
        sym.linkname = "/etc/passwd"
        tf.addfile(sym)
    with pytest.raises(remote.RemoteError, match="non-regular"):
        remote._unpack(buf.getvalue(), tmp_path / "unpack", "lbl")

    # _git redacts embedded tokens in error messages
    with pytest.raises(remote.RemoteError) as exc_info:
        remote._git(["ls-remote", "https://user:SUPER_SECRET_TOKEN@127.0.0.1:1/repo.git"], tmp_path)
    assert "SUPER_SECRET_TOKEN" not in str(exc_info.value)
    assert "<redacted>" in str(exc_info.value)
