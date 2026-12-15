//! Pure-Rust, `#![forbid(unsafe_code)]` parsers for libpq `.pgpass` password files and
//! `pg_service.conf` INI service definition files.

use crate::Error;
use std::fs;
use std::path::{Path, PathBuf};

/// Looks up a password in a libpq `.pgpass` file matching `(hostname, port, dbname, username)`.
///
/// Matches libpq `passwordFromFile`:
/// - Missing/unreadable files return `Ok(None)`.
/// - On Unix, non-regular files or files with group/world permissions (`mode & 0o077 != 0`)
///   are ignored with a warning log.
/// - Lines starting with `#` and empty lines are skipped.
/// - Each record has 5 colon-separated fields: `hostname:port:database:username:password`.
///   An unescaped `*` in any of the first four fields acts as a wildcard; `\` escapes any
///   character (including `\:` and `\\`).
pub(crate) fn lookup_pgpass_file(
    path: &Path,
    hostname: &str,
    port: u16,
    dbname: &str,
    username: &str,
) -> Option<Vec<u8>> {
    if dbname.is_empty() || username.is_empty() {
        return None;
    }

    let meta = match fs::metadata(path) {
        Ok(m) => m,
        Err(_) => return None,
    };

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if !meta.is_file() {
            log::warn!(
                "password file \"{}\" is not a plain file; ignoring",
                path.display()
            );
            return None;
        }
        if meta.mode() & 0o077 != 0 {
            log::warn!(
                "password file \"{}\" has group or world access; permissions should be u=rw (0600) or less; ignoring",
                path.display()
            );
            return None;
        }
    }
    #[cfg(not(unix))]
    {
        if !meta.is_file() {
            return None;
        }
    }

    let content = fs::read_to_string(path).ok()?;
    let port_str = port.to_string();
    lookup_pgpass_content(&content, hostname, &port_str, dbname, username)
}

/// Pure in-memory `.pgpass` lookup matching libpq `passwordFromFile` / `pwdfMatchesString`.
pub(crate) fn lookup_pgpass_content(
    content: &str,
    hostname: &str,
    port: &str,
    dbname: &str,
    username: &str,
) -> Option<Vec<u8>> {
    if dbname.is_empty() || username.is_empty() {
        return None;
    }
    let effective_host = if hostname.is_empty() {
        "localhost"
    } else {
        hostname
    };
    let effective_port = if port.is_empty() { "5432" } else { port };

    for raw_line in content.lines() {
        let line = raw_line.trim_end_matches('\r');
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some(rest) = pgpass_match_field(line, effective_host) else {
            continue;
        };
        let Some(rest) = pgpass_match_field(rest, effective_port) else {
            continue;
        };
        let Some(rest) = pgpass_match_field(rest, dbname) else {
            continue;
        };
        let Some(rest) = pgpass_match_field(rest, username) else {
            continue;
        };
        return Some(pgpass_unescape_password(rest).into_bytes());
    }

    None
}

/// Matches one colon-terminated `.pgpass` field against `target`, returning the remainder
/// immediately after the terminating unescaped `:`.
fn pgpass_match_field<'a>(input: &'a str, target: &str) -> Option<&'a str> {
    // Literal unescaped `*:` matches any value (matching libpq `pwdfMatchesString`).
    if let Some(rest) = input.strip_prefix("*:") {
        return Some(rest);
    }

    let mut chars = input.char_indices();
    let mut unescaped = String::new();
    while let Some((idx, ch)) = chars.next() {
        match ch {
            ':' => {
                if unescaped == target {
                    return Some(&input[idx + 1..]);
                }
                return None;
            }
            '\\' => {
                if let Some((_, escaped)) = chars.next() {
                    unescaped.push(escaped);
                } else {
                    return None;
                }
            }
            other => unescaped.push(other),
        }
    }
    None
}

/// Unescapes the password field (up to the next unescaped `:` or end of line, matching libpq).
fn pgpass_unescape_password(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars();
    while let Some(ch) = chars.next() {
        match ch {
            ':' => break,
            '\\' => {
                if let Some(escaped) = chars.next() {
                    out.push(escaped);
                } else {
                    break;
                }
            }
            other => out.push(other),
        }
    }
    out
}

/// Resolves the default user `.pgpass` file path (`$PGPASSFILE` or `~/.pgpass` on Unix /
/// `%APPDATA%\postgresql\pgpass.conf` on Windows), if known.
pub(crate) fn default_pgpass_path() -> Option<PathBuf> {
    if let Ok(path) = std::env::var("PGPASSFILE")
        && !path.is_empty()
    {
        return Some(PathBuf::from(path));
    }
    #[cfg(unix)]
    {
        std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".pgpass"))
    }
    #[cfg(windows)]
    {
        std::env::var_os("APPDATA")
            .map(|d| PathBuf::from(d).join("postgresql").join("pgpass.conf"))
    }
    #[cfg(not(any(unix, windows)))]
    {
        None
    }
}

/// Parses a `pg_service.conf` file's contents and returns the ordered `(key, value)` pairs
/// inside the `[service_name]` section, or `Ok(None)` if the section is not present.
///
/// Matches libpq `parseServiceFile`:
/// - Leading and trailing whitespace on each line is trimmed.
/// - Empty lines and lines starting with `#` are skipped.
/// - `[name]` opens a section; the next `[` closes the matched section.
/// - Inside the matched section, each line must be `key=value`; nested `service=...` is
///   rejected.
pub(crate) fn parse_service_content(
    content: &str,
    service_name: &str,
    source_label: &str,
) -> Result<Option<Vec<(String, String)>>, Error> {
    let mut in_group = false;
    let mut found = false;
    let mut entries = Vec::new();

    for (idx, raw_line) in content.lines().enumerate() {
        let linenr = idx + 1;
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(rest) = line.strip_prefix('[') {
            if in_group {
                break;
            }
            if rest.starts_with(service_name) && rest.as_bytes().get(service_name.len()) == Some(&b']')
            {
                in_group = true;
                found = true;
            }
            continue;
        }
        if !in_group {
            continue;
        }
        let Some((key, val)) = line.split_once('=') else {
            return Err(Error::config_parse(
                format!("syntax error in service file \"{source_label}\", line {linenr}").into(),
            ));
        };
        if key == "service" {
            return Err(Error::config_parse(
                format!(
                    "nested service specifications not supported in service file \"{source_label}\", line {linenr}"
                )
                .into(),
            ));
        }
        entries.push((key.to_owned(), val.to_owned()));
    }

    if found {
        Ok(Some(entries))
    } else {
        Ok(None)
    }
}

/// Loads parameters for `service_name` from an explicit `servicefile`, or searches the
/// standard libpq locations (`$PGSERVICEFILE`, `~/.pg_service.conf`, `$PGSYSCONFDIR/pg_service.conf`,
/// `/etc/postgresql-common/pg_service.conf`, `/etc/pg_service.conf`).
pub(crate) fn load_service_entries(
    service_name: &str,
    explicit_file: Option<&Path>,
) -> Result<Vec<(String, String)>, Error> {
    if let Some(path) = explicit_file {
        let content = fs::read_to_string(path).map_err(|_| {
            Error::config_parse(format!("service file \"{}\" not found", path.display()).into())
        })?;
        let label = path.display().to_string();
        return match parse_service_content(&content, service_name, &label)? {
            Some(entries) => Ok(entries),
            None => Err(Error::config_parse(
                format!("definition of service \"{service_name}\" not found in \"{label}\"").into(),
            )),
        };
    }

    // Check PGSERVICEFILE first (explicit env override: missing file is an error, matching libpq).
    if let Ok(env_file) = std::env::var("PGSERVICEFILE")
        && !env_file.is_empty()
    {
        return load_service_entries(service_name, Some(Path::new(&env_file)));
    }

    let mut candidates: Vec<PathBuf> = Vec::new();
    #[cfg(unix)]
    if let Some(home) = std::env::var_os("HOME") {
        candidates.push(PathBuf::from(home).join(".pg_service.conf"));
    }
    #[cfg(windows)]
    if let Some(appdata) = std::env::var_os("APPDATA") {
        candidates.push(
            PathBuf::from(appdata)
                .join("postgresql")
                .join(".pg_service.conf"),
        );
    }
    if let Ok(sysconf) = std::env::var("PGSYSCONFDIR")
        && !sysconf.is_empty()
    {
        candidates.push(PathBuf::from(sysconf).join("pg_service.conf"));
    }
    #[cfg(unix)]
    {
        candidates.push(PathBuf::from("/etc/postgresql-common/pg_service.conf"));
        candidates.push(PathBuf::from("/etc/pg_service.conf"));
    }

    for path in candidates {
        if let Ok(content) = fs::read_to_string(&path) {
            let label = path.display().to_string();
            if let Some(entries) = parse_service_content(&content, service_name, &label)? {
                return Ok(entries);
            }
        }
    }

    Err(Error::config_parse(
        format!("definition of service \"{service_name}\" not found").into(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pgpass_matches_exact_wildcards_and_escapes() {
        let content = "\
# comment line

db.example:5432:app:alice:plainsecret
db.example:5432:app:bob:pass\\:with\\:colons\\\\slash
*:5433:*:charlie:fallback
escaped\\:host:*:mydb:dave:pw123
*:5432:*:wild\\*user:escaped_star
";
        assert_eq!(
            lookup_pgpass_content(content, "db.example", "5432", "app", "alice").as_deref(),
            Some(&b"plainsecret"[..])
        );
        assert_eq!(
            lookup_pgpass_content(content, "db.example", "5432", "app", "bob").as_deref(),
            Some(&b"pass:with:colons\\slash"[..])
        );
        assert_eq!(
            lookup_pgpass_content(content, "any.host", "5433", "other", "charlie").as_deref(),
            Some(&b"fallback"[..])
        );
        assert_eq!(
            lookup_pgpass_content(content, "escaped:host", "9999", "mydb", "dave").as_deref(),
            Some(&b"pw123"[..])
        );
        assert_eq!(
            lookup_pgpass_content(content, "h", "5432", "d", "wild*user").as_deref(),
            Some(&b"escaped_star"[..])
        );
        // Literal `wild*user` must NOT act as a wildcard for other usernames.
        assert_eq!(
            lookup_pgpass_content(content, "h", "5432", "d", "someone_else"),
            None
        );
    }

    #[test]
    fn pg_service_parses_sections_and_rejects_nested_service() {
        let content = "\
# service definitions
[staging]
host=staging.internal
port=5433
dbname=stage_db

[prod]
host=prod-1.internal,prod-2.internal
port=5432
dbname=prod_db
user=app
sslmode=verify-full
options=-c search_path=app
";
        let prod = parse_service_content(content, "prod", "test.conf")
            .unwrap()
            .unwrap();
        assert_eq!(
            prod,
            vec![
                ("host".into(), "prod-1.internal,prod-2.internal".into()),
                ("port".into(), "5432".into()),
                ("dbname".into(), "prod_db".into()),
                ("user".into(), "app".into()),
                ("sslmode".into(), "verify-full".into()),
                ("options".into(), "-c search_path=app".into()),
            ]
        );
        assert!(
            parse_service_content(content, "missing", "test.conf")
                .unwrap()
                .is_none()
        );

        let nested = "[bad]\nservice=other\n";
        assert!(parse_service_content(nested, "bad", "test.conf").is_err());

        let bad_syntax = "[bad]\nnot_a_pair\n";
        assert!(parse_service_content(bad_syntax, "bad", "test.conf").is_err());
    }

    #[cfg(unix)]
    #[test]
    fn pgpass_file_enforces_0600_permissions_on_unix() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!(
            "pg_client_core_pgpass_test_{}",
            std::process::id()
        ));
        let _ = fs::create_dir_all(&dir);
        let path = dir.join("pgpass");
        fs::write(&path, "localhost:5432:mydb:myuser:topsecret\n").unwrap();

        // World-readable must be rejected (returns None).
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(
            lookup_pgpass_file(&path, "localhost", 5432, "mydb", "myuser"),
            None
        );

        // 0600 succeeds.
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(
            lookup_pgpass_file(&path, "localhost", 5432, "mydb", "myuser").as_deref(),
            Some(&b"topsecret"[..])
        );

        let _ = fs::remove_file(&path);
        let _ = fs::remove_dir(&dir);
    }
}
