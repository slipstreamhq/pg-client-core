//! Connection string tests ported from the reference clients.
//!
//! `tp_parse`: `tokio-postgres/tests/test/parse.rs` at rust-postgres `6c161e3`, complete.
//!
//! `libpq_uri`: `src/interfaces/libpq/t/001_uri.pl` at Postgres `REL_18_STABLE`, every
//! case. libpq prints what it parsed; here the expectation is the `Config` the same
//! string must produce, with two known differences by design:
//!
//! - A URL host without a port gets port 5432 here, as in `tokio-postgres`. libpq leaves
//!   the port unset, which means the same thing.
//!
//! Running them found five leniencies inherited from `tokio-postgres`, now fixed: invalid
//! percent-encodings and `%00` were accepted, `postgres://@host` named an empty user,
//! `postgres://:5433` kept an empty host, `postgres://[]` was accepted, and a `port` in
//! the query was appended after the authority's default port instead of replacing it.
//!
//! Skipped: the three `PGSSLROOTCERT=system` cases as environment cases (there is no
//! environment lookup here); their `sslmode` values are asserted without it.

use super::*;

fn check(s: &str, config: &Config) {
    assert_eq!(s.parse::<Config>().expect(s), *config, "`{s}`");
}

fn rejected(s: &str) {
    assert!(s.parse::<Config>().is_err(), "`{s}` must be rejected");
}

mod tp_parse {
    use super::*;
    use std::time::Duration;

    #[test]
    fn pairs_ok() {
        check(
            r"user=foo password=' fizz \'buzz\\ ' application_name = ''",
            Config::new()
                .user("foo")
                .password(r" fizz 'buzz\ ")
                .application_name(""),
        );
    }

    #[test]
    fn pairs_ws() {
        check(
            " user\t=\r\n\x0bfoo \t password = hunter2 ",
            Config::new().user("foo").password("hunter2"),
        );
    }

    #[test]
    fn settings() {
        check(
            "connect_timeout=3 keepalives=0 keepalives_idle=30 target_session_attrs=read-write",
            Config::new()
                .connect_timeout(Duration::from_secs(3))
                .keepalives(false)
                .keepalives_idle(Duration::from_secs(30))
                .target_session_attrs(TargetSessionAttrs::ReadWrite),
        );
        check(
            "connect_timeout=3 keepalives=0 keepalives_idle=30 target_session_attrs=read-only",
            Config::new()
                .connect_timeout(Duration::from_secs(3))
                .keepalives(false)
                .keepalives_idle(Duration::from_secs(30))
                .target_session_attrs(TargetSessionAttrs::ReadOnly),
        );
        check(
            "sslnegotiation=direct",
            Config::new().ssl_negotiation(SslNegotiation::Direct),
        );
    }

    #[test]
    fn keepalive_settings() {
        check(
            "keepalives=1 keepalives_idle=15 keepalives_interval=5 keepalives_retries=9",
            Config::new()
                .keepalives(true)
                .keepalives_idle(Duration::from_secs(15))
                .keepalives_interval(Duration::from_secs(5))
                .keepalives_retries(9),
        );
    }

    #[test]
    fn url() {
        check("postgresql://", &Config::new());
        check(
            "postgresql://localhost",
            Config::new().host("localhost").port(5432),
        );
        check(
            "postgresql://localhost:5433",
            Config::new().host("localhost").port(5433),
        );
        check(
            "postgresql://localhost/mydb",
            Config::new().host("localhost").port(5432).dbname("mydb"),
        );
        check(
            "postgresql://user@localhost",
            Config::new().user("user").host("localhost").port(5432),
        );
        check(
            "postgresql://user:secret@localhost",
            Config::new()
                .user("user")
                .password("secret")
                .host("localhost")
                .port(5432),
        );
        check(
            "postgresql://other@localhost/otherdb?connect_timeout=10&application_name=myapp",
            Config::new()
                .user("other")
                .host("localhost")
                .port(5432)
                .dbname("otherdb")
                .connect_timeout(Duration::from_secs(10))
                .application_name("myapp"),
        );
        check(
            "postgresql://host1:123,host2:456/somedb?target_session_attrs=any&application_name=myapp",
            Config::new()
                .host("host1")
                .port(123)
                .host("host2")
                .port(456)
                .dbname("somedb")
                .target_session_attrs(TargetSessionAttrs::Any)
                .application_name("myapp"),
        );
        check(
            "postgresql:///mydb?host=localhost&port=5433",
            Config::new().dbname("mydb").host("localhost").port(5433),
        );
        check(
            "postgresql://[2001:db8::1234]/database",
            Config::new()
                .host("2001:db8::1234")
                .port(5432)
                .dbname("database"),
        );
        check(
            "postgresql://[2001:db8::1234]:5433/database",
            Config::new()
                .host("2001:db8::1234")
                .port(5433)
                .dbname("database"),
        );
        #[cfg(unix)]
        {
            check(
                "postgresql:///dbname?host=/var/lib/postgresql",
                Config::new()
                    .dbname("dbname")
                    .host_path("/var/lib/postgresql"),
            );
            check(
                "postgresql://%2Fvar%2Flib%2Fpostgresql/dbname",
                Config::new()
                    .host_path("/var/lib/postgresql")
                    .port(5432)
                    .dbname("dbname"),
            );
        }
    }
}

mod libpq_uri {
    use super::*;

    fn inet(host: &str, port: u16) -> Config {
        let mut c = Config::new();
        c.host(host).port(port);
        c
    }

    #[test]
    fn user_password_host_port_db() {
        check(
            "postgresql://uri-user:secret@host:12345/db",
            inet("host", 12345)
                .user("uri-user")
                .password("secret")
                .dbname("db"),
        );
    }

    #[test]
    fn user_host_port_db() {
        check(
            "postgresql://uri-user@host:12345/db",
            inet("host", 12345).user("uri-user").dbname("db"),
        );
    }

    #[test]
    fn user_host_db() {
        check(
            "postgresql://uri-user@host/db",
            inet("host", 5432).user("uri-user").dbname("db"),
        );
    }

    #[test]
    fn host_port_db() {
        check(
            "postgresql://host:12345/db",
            inet("host", 12345).dbname("db"),
        );
    }

    #[test]
    fn host_db() {
        check("postgresql://host/db", inet("host", 5432).dbname("db"));
    }

    #[test]
    fn user_host_port_trailing_slash() {
        check(
            "postgresql://uri-user@host:12345/",
            inet("host", 12345).user("uri-user"),
        );
    }

    #[test]
    fn user_host_trailing_slash() {
        check(
            "postgresql://uri-user@host/",
            inet("host", 5432).user("uri-user"),
        );
    }

    #[test]
    fn user_only() {
        check("postgresql://uri-user@", Config::new().user("uri-user"));
    }

    #[test]
    fn host_port_trailing_slash() {
        check("postgresql://host:12345/", &inet("host", 12345));
    }

    #[test]
    fn host_port() {
        check("postgresql://host:12345", &inet("host", 12345));
    }

    #[test]
    fn host_trailing_slash() {
        check("postgresql://host/", &inet("host", 5432));
    }

    #[test]
    fn host_only() {
        check("postgresql://host", &inet("host", 5432));
    }

    #[test]
    fn empty() {
        check("postgresql://", &Config::new());
    }

    #[test]
    fn hostaddr_query() {
        check(
            "postgresql://?hostaddr=127.0.0.1",
            Config::new().hostaddr("127.0.0.1".parse().unwrap()),
        );
    }

    #[test]
    fn host_and_hostaddr() {
        check(
            "postgresql://example.com?hostaddr=63.1.2.4",
            inet("example.com", 5432).hostaddr("63.1.2.4".parse().unwrap()),
        );
    }

    #[test]
    fn percent_encoded_host() {
        check("postgresql://%68ost/", &inet("host", 5432));
    }

    #[test]
    fn user_in_query() {
        check(
            "postgresql://host/db?user=uri-user",
            inet("host", 5432).user("uri-user").dbname("db"),
        );
    }

    #[test]
    fn user_and_port_in_query() {
        check(
            "postgresql://host/db?user=uri-user&port=12345",
            inet("host", 12345).user("uri-user").dbname("db"),
        );
    }

    #[test]
    fn percent_encoded_query_key() {
        check(
            "postgresql://host/db?u%73er=someotheruser&port=12345",
            inet("host", 12345).user("someotheruser").dbname("db"),
        );
    }

    #[test]
    fn unknown_percent_encoded_query_key_is_rejected() {
        rejected("postgresql://host/db?u%7aer=someotheruser&port=12345");
    }

    #[test]
    fn host_port_user_in_query() {
        check(
            "postgresql://host:12345?user=uri-user",
            inet("host", 12345).user("uri-user"),
        );
    }

    #[test]
    fn host_user_in_query() {
        check(
            "postgresql://host?user=uri-user",
            inet("host", 5432).user("uri-user"),
        );
    }

    #[test]
    fn spaces_around_query_keys_and_values() {
        check(
            "postgresql://host?  user = uri-user & port  = 12345 ",
            inet("host", 12345).user("uri-user"),
        );
    }

    #[test]
    fn trailing_data_in_query_key_is_rejected() {
        rejected("postgresql://host?  user user  =  uri  & port = 12345 12 ");
    }

    #[test]
    fn trailing_data_in_query_value_is_rejected() {
        rejected("postgresql://host?  user  =  uri-user  & port = 12345 12 ");
    }

    #[test]
    fn empty_query() {
        check("postgresql://host?", &inet("host", 5432));
    }

    #[test]
    fn ipv6_port_db() {
        check(
            "postgresql://[::1]:12345/db",
            inet("::1", 12345).dbname("db"),
        );
    }

    #[test]
    fn ipv6_db() {
        check("postgresql://[::1]/db", inet("::1", 5432).dbname("db"));
    }

    #[test]
    fn ipv6_trailing_slash() {
        check(
            "postgresql://[2001:db8::1234]/",
            &inet("2001:db8::1234", 5432),
        );
    }

    #[test]
    fn bracketed_host_that_is_not_an_address() {
        check(
            "postgresql://[200z:db8::1234]/",
            &inet("200z:db8::1234", 5432),
        );
    }

    #[test]
    fn ipv6_only() {
        check("postgresql://[::1]", &inet("::1", 5432));
    }

    #[test]
    fn postgres_scheme_empty() {
        check("postgres://", &Config::new());
    }

    #[test]
    fn postgres_scheme_slash() {
        check("postgres:///", &Config::new());
    }

    #[test]
    fn postgres_scheme_db() {
        check("postgres:///db", Config::new().dbname("db"));
    }

    #[test]
    fn postgres_scheme_user_db() {
        check(
            "postgres://uri-user@/db",
            Config::new().user("uri-user").dbname("db"),
        );
    }

    #[cfg(unix)]
    #[test]
    fn socket_dir_in_query() {
        check(
            "postgres://?host=/path/to/socket/dir",
            Config::new().host_path("/path/to/socket/dir"),
        );
    }

    #[test]
    fn unknown_query_key_is_rejected() {
        rejected("postgresql://host?uzer=");
    }

    #[test]
    fn wrong_scheme_is_rejected() {
        rejected("postgre://");
    }

    #[test]
    fn unterminated_ipv6_is_rejected() {
        rejected("postgres://[::1");
    }

    #[test]
    fn empty_ipv6_is_rejected() {
        rejected("postgres://[]");
    }

    #[test]
    fn junk_after_ipv6_is_rejected() {
        rejected("postgres://[::1]z");
    }

    #[test]
    fn query_without_separator_is_rejected() {
        rejected("postgresql://host?zzz");
    }

    #[test]
    fn query_values_without_separator_are_rejected() {
        rejected("postgresql://host?value1&value2");
    }

    #[test]
    fn query_with_extra_separator_is_rejected() {
        rejected("postgresql://host?key=key=value");
        // With a known key too, so it is the `=` that is rejected.
        rejected("postgresql://host?application_name=a=b");
        check(
            "postgresql://host?application_name=a%3Db",
            inet("host", 5432).application_name("a=b"),
        );
    }

    #[test]
    fn spaces_inside_a_query_value_are_rejected() {
        rejected("postgresql://host?application_name=my app");
        check(
            "postgresql://host?application_name=my%20app",
            inet("host", 5432).application_name("my app"),
        );
    }

    #[test]
    fn an_empty_host_among_several_is_rejected() {
        rejected("postgres://h:1,:2/");
    }

    #[test]
    fn bad_percent_token_in_query_is_rejected() {
        rejected("postgres://host?dbname=%XXfoo");
    }

    #[test]
    fn percent_encoded_nul_is_rejected() {
        rejected("postgresql://a%00b");
    }

    #[test]
    fn bad_percent_token_in_host_is_rejected() {
        rejected("postgresql://%zz");
    }

    #[test]
    fn short_percent_token_is_rejected() {
        rejected("postgresql://%1");
    }

    #[test]
    fn lone_percent_is_rejected() {
        rejected("postgresql://%");
    }

    #[test]
    fn empty_userinfo() {
        check("postgres://@host", &inet("host", 5432));
    }

    #[test]
    fn empty_port() {
        check("postgres://host:/", &inet("host", 5432));
    }

    #[test]
    fn port_without_host() {
        check("postgres://:12345/", Config::new().port(12345));
    }

    #[cfg(unix)]
    #[test]
    fn user_and_socket_dir_in_query() {
        check(
            "postgres://otheruser@?host=/no/such/directory",
            Config::new()
                .user("otheruser")
                .host_path("/no/such/directory"),
        );
    }

    #[cfg(unix)]
    #[test]
    fn user_slash_and_socket_dir_in_query() {
        check(
            "postgres://otheruser@/?host=/no/such/directory",
            Config::new()
                .user("otheruser")
                .host_path("/no/such/directory"),
        );
    }

    #[cfg(unix)]
    #[test]
    fn user_port_and_socket_path_in_query() {
        check(
            "postgres://otheruser@:12345?host=/no/such/socket/path",
            Config::new()
                .user("otheruser")
                .port(12345)
                .host_path("/no/such/socket/path"),
        );
    }

    #[cfg(unix)]
    #[test]
    fn user_port_db_and_socket_path_in_query() {
        check(
            "postgres://otheruser@:12345/db?host=/path/to/socket",
            Config::new()
                .user("otheruser")
                .port(12345)
                .dbname("db")
                .host_path("/path/to/socket"),
        );
    }

    #[cfg(unix)]
    #[test]
    fn port_db_and_socket_path_in_query() {
        check(
            "postgres://:12345/db?host=/path/to/socket",
            Config::new()
                .port(12345)
                .dbname("db")
                .host_path("/path/to/socket"),
        );
    }

    #[cfg(unix)]
    #[test]
    fn port_and_socket_path_in_query() {
        check(
            "postgres://:12345?host=/path/to/socket",
            Config::new().port(12345).host_path("/path/to/socket"),
        );
    }

    #[cfg(unix)]
    #[test]
    fn percent_encoded_socket_dir_as_host() {
        check(
            "postgres://%2Fvar%2Flib%2Fpostgresql/dbname",
            Config::new()
                .host_path("/var/lib/postgresql")
                .port(5432)
                .dbname("dbname"),
        );
    }

    #[test]
    fn sslmode_disable() {
        check(
            "postgresql://host?sslmode=disable",
            inet("host", 5432).ssl_mode(SslMode::Disable),
        );
    }

    #[test]
    fn sslmode_prefer() {
        check(
            "postgresql://host?sslmode=prefer",
            inet("host", 5432).ssl_mode(SslMode::Prefer),
        );
    }

    #[test]
    fn sslmode_verify_and_allow_modes() {
        check(
            "postgresql://host?sslmode=verify-full",
            inet("host", 5432).ssl_mode(SslMode::VerifyFull),
        );
        check(
            "postgresql://host?sslmode=verify-ca",
            inet("host", 5432).ssl_mode(SslMode::VerifyCa),
        );
        check(
            "postgresql://host?sslmode=allow",
            inet("host", 5432).ssl_mode(SslMode::Allow),
        );
    }
}
