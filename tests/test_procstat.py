import pytest

from stopparsers.procstat import group_usage, read_processes

from .conftest import write_process


@pytest.mark.parametrize(
    ("name", "group"),
    [
        ("php-fpm8.3", "php-fpm"),
        ("mysqld", "mysqld"),
        ("mariadbd", "mysqld"),
        ("nginx", "nginx"),
        ("redis-server", "redis"),
        ("node", "node"),
        ("dockerd", "docker"),
        ("containerd-shim", "docker"),
        ("x ) with spaces", "other"),
    ],
)
def test_process_fields_and_groups(tmp_path, name, group):
    write_process(tmp_path, 42, name, 12, 3, 701)
    assert read_processes(tmp_path) == {(42, 701): (group, 15)}


def test_group_totals_skip_recycled_disappeared_or_invalid_processes(tmp_path):
    for pid in range(1, 6):
        write_process(tmp_path, pid, "nginx", 5, 5)
    before = read_processes(tmp_path)
    write_process(tmp_path, 1, "nginx", 15, 5)
    write_process(tmp_path, 2, "nginx", 25, 15)
    write_process(tmp_path, 3, "nginx", 500, 300, started=2)
    write_process(tmp_path, 4, "nginx", 1, 1)
    (tmp_path / "5/stat").write_text("5 (bad) S")
    (tmp_path / "6").mkdir()
    write_process(tmp_path, 7, "node", 50, 20)
    after = read_processes(tmp_path)
    assert len(after) == 5
    assert group_usage(before, after, 200) == {"nginx": 20.0}
