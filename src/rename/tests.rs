use super::*;
use tempfile::tempdir;
fn mock(dir: &Path, file: &str) -> PathBuf {
    let path = dir.join(file);
    fs::write(&path, file).unwrap();
    path
}

#[test]
fn template_is_literal_and_keeps_final_extension() {
    let pattern = Pattern {
        template: "{номер} {имя}".into(),
        find: "копия".into(),
        replacement: "фото".into(),
        start: 4,
    };
    assert_eq!(
        pattern.render("копия.{номер}.tar.gz", 1).unwrap(),
        "005 фото.{номер}.tar.gz"
    );
    assert_eq!(pattern.render(".env", 0).unwrap(), "004 .env");
    assert!(
        Pattern {
            template: "{ошибка}".into(),
            ..Default::default()
        }
        .render("abc", 1)
        .is_err()
    );
}

#[test]
fn reject_paths_reserved_and_invalid_names() {
    for s in [
        "..",
        ".",
        "../new",
        "C:\\bad",
        "x:y",
        "aux.TXT",
        "LPT9",
        "null\0",
        "a?",
        "file.",
        "foo ",
        "",
        "COM¹.txt",
    ] {
        assert!(validate_name(s).is_err(), "{s:?}");
    }
    assert!(validate_name(&"я".repeat(128)).is_err());
    assert!(validate_name("Проект 2026.txt").is_ok());
}

#[test]
fn preview_requires_confirmation_then_undo() {
    let tmp = tempdir().unwrap();
    let a = mock(tmp.path(), "a.txt");
    let b = mock(tmp.path(), "b.txt");
    let mut tool = Tool::default();
    tool.load(Ok(vec![b.clone(), a.clone()]));
    tool.commit();
    assert!(a.exists() && b.exists());
    tool.confirm = true;
    tool.commit();
    assert_eq!(tool.undo.len(), 2, "{}", tool.message);
    assert_eq!(
        fs::read_to_string(tmp.path().join("b_002.txt")).unwrap(),
        "b.txt"
    );
    tool.undo_mode = true;
    tool.confirm = true;
    tool.commit();
    assert!(a.exists() && b.exists() && tool.undo.is_empty());
}

#[test]
fn collisions_block_batch_before_changes() {
    let tmp = tempdir().unwrap();
    let a = mock(tmp.path(), "a.txt");
    let b = mock(tmp.path(), "b.txt");
    let mut rows = select(vec![a.clone(), b.clone()]).unwrap();
    preview(
        &mut rows,
        Some(&Pattern {
            template: "one".into(),
            ..Default::default()
        }),
    );
    assert!(rows[1].issue.is_some());
    assert!(execute(rows).reversed.is_empty());
    let mut rows = select(vec![a.clone(), b.clone()]).unwrap();
    preview(&mut rows, Some(&Pattern::default()));
    let outside = mock(tmp.path(), "b_002.txt");
    assert!(execute(rows).reversed.is_empty());
    assert_eq!(fs::read_to_string(outside).unwrap(), "b_002.txt");
    assert!(a.exists() && b.exists());
}

#[test]
fn competing_destination_never_overwritten_and_successful_prefix_undoable() {
    let tmp = tempdir().unwrap();
    let a = mock(tmp.path(), "a.txt");
    let b = mock(tmp.path(), "b.txt");
    let mut rows = select(vec![a.clone(), b.clone()]).unwrap();
    preview(&mut rows, Some(&Pattern::default()));
    let result = execute_with(rows, |r| {
        if r.from == "b.txt" {
            mock(tmp.path(), "b_002.txt");
        }
        platform::apply(&r.dir, &r.from, &r.to, &r.selection)
    });
    assert!(result.failure.is_some());
    assert_eq!(result.reversed.len(), 1);
    assert_eq!(result.remaining.len(), 1);
    assert!(!a.exists() && b.exists());
    assert_eq!(
        fs::read_to_string(tmp.path().join("b_002.txt")).unwrap(),
        "b_002.txt"
    );
    assert!(execute(result.reversed).failure.is_none());
    assert!(a.exists());
}

#[test]
fn undo_rejects_replaced_source_and_occupied_original() {
    let tmp = tempdir().unwrap();
    let a = mock(tmp.path(), "a.txt");
    let mut rows = select(vec![a.clone()]).unwrap();
    preview(&mut rows, Some(&Pattern::default()));
    let result = execute(rows);
    let renamed = tmp.path().join("a_001.txt");
    mock(tmp.path(), "a.txt");
    let result = execute(result.reversed);
    assert!(result.failure.is_some());
    fs::rename(&a, tmp.path().join("unrelated")).unwrap();
    fs::rename(&renamed, tmp.path().join("saved")).unwrap();
    fs::write(&renamed, "a.txt").unwrap();
    assert!(execute(result.remaining).failure.is_some());
    assert!(renamed.exists() && !a.exists());
}

#[test]
fn folder_only_lists_immediate_regular_files() {
    let tmp = tempdir().unwrap();
    let child = tmp.path().join("subfolder");
    fs::create_dir(&child).unwrap();
    mock(&child, "nested");
    let original = mock(tmp.path(), "top");
    #[cfg(unix)]
    {
        let link = tmp.path().join("link");
        std::os::unix::fs::symlink(&original, &link).unwrap();
        assert!(Entry::new(link).is_err());
    }
    assert_eq!(folder(tmp.path()).unwrap(), vec![original]);
}

#[test]
#[cfg(unix)]
fn switched_parent_with_hard_link_is_refused() {
    let tmp = tempdir().unwrap();
    let dir = tmp.path().join("chosen");
    let other = tmp.path().join("moved");
    fs::create_dir(&dir).unwrap();
    let a = mock(&dir, "a.txt");
    let mut rows = select(vec![a.clone()]).unwrap();
    preview(&mut rows, Some(&Pattern::default()));
    fs::rename(&dir, &other).unwrap();
    fs::create_dir(&dir).unwrap();
    fs::hard_link(other.join("a.txt"), &a).unwrap();
    assert!(execute(rows).failure.is_some());
    assert!(a.exists() && other.join("a.txt").exists());
}
