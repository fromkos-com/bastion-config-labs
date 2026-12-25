//! Lambda handler containing no Bastion Config SDK or delivery logic.
//!
//! `bootstrap` starts rp-sidecar during execution-environment initialization.
//! The sidecar fetches or restores the mTLS bundle under `/tmp`, then execs
//! this custom runtime. Warm invocations reuse the process and sealed cache.

use std::{
    env, fs,
    net::ToSocketAddrs,
    sync::atomic::{AtomicUsize, Ordering},
};

use lambda_runtime::{run, service_fn, Error, LambdaEvent};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::{ClientConfig, RootCertStore};
use serde_json::{json, Value};

static INVOCATIONS: AtomicUsize = AtomicUsize::new(0);

#[tokio::main]
async fn main() -> Result<(), Error> {
    run(service_fn(handler)).await
}

async fn handler(_event: LambdaEvent<Value>) -> Result<Value, Error> {
    let invocation = INVOCATIONS.fetch_add(1, Ordering::SeqCst) + 1;
    let cert_dir = env::var("PG_CERT_DIR").unwrap_or_else(|_| "/tmp/bastion-pg/certs".into());
    let cache_path = env::var("BASTION_CACHE_PATH")
        .ok()
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| "/tmp/bastion-pg/client-bundle.cache".into());
    let (pg_san, target_user) = parse_target(&required("PG_TARGET")?)?;
    let schema = env::var("PGSCHEMA")
        .or_else(|_| env::var("PG_SCHEMA"))
        .ok()
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| "public".into());
    let network_host = env::var("PGHOST")
        .or_else(|_| env::var("PG_HOST"))
        .unwrap_or_else(|_| pg_san.clone());
    let port = env::var("PGPORT")
        .or_else(|_| env::var("PG_PORT"))
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(5432);

    let mut roots = RootCertStore::empty();
    for ca in CertificateDer::pem_file_iter(format!("{cert_dir}/ca.crt"))? {
        roots.add(ca?)?;
    }
    let chain = CertificateDer::pem_file_iter(format!("{cert_dir}/client.crt"))?
        .collect::<Result<Vec<_>, _>>()?;
    let key = PrivateKeyDer::from_pem_file(format!("{cert_dir}/client.key"))?;
    let tls = ClientConfig::builder()
        .with_root_certificates(roots)
        .with_client_auth_cert(chain, key)?;

    let mut config = tokio_postgres::Config::new();
    config
        // Keep TLS identity bound to PG_TARGET even when PGHOST supplies a
        // network route such as a private address or host.docker.internal.
        .host(&pg_san)
        .port(port)
        .dbname(
            env::var("PGDATABASE")
                .or_else(|_| env::var("PG_DATABASE"))
                .unwrap_or_else(|_| "postgres".into()),
        )
        .user(env::var("PGUSER").unwrap_or(target_user))
        .ssl_mode(tokio_postgres::config::SslMode::Require);

    if network_host != pg_san {
        let address = (network_host.as_str(), port)
            .to_socket_addrs()?
            .next()
            .ok_or_else(|| std::io::Error::other("PGHOST resolved to no address"))?;
        config.hostaddr(address.ip());
    }

    let connector = tokio_postgres_rustls::MakeRustlsConnect::new(tls);
    let (client, connection) = config.connect(connector).await?;
    tokio::spawn(async move {
        if let Err(error) = connection.await {
            eprintln!("connection closed: {error}");
        }
    });

    let row = client
        .query_one(
            "select current_user::text, current_database()::text, \
                    coalesce(current_schema()::text,''), s.ssl, coalesce(s.version,''), \
                    coalesce(s.cipher,''), coalesce(s.client_dn,''), \
                    coalesce(s.client_serial::text,'') \
               from pg_stat_ssl s where s.pid = pg_backend_pid()",
            &[],
        )
        .await?;

    let table_rows = client
        .query(
            "select c.relname::text \
               from pg_catalog.pg_class c \
               join pg_catalog.pg_namespace n on n.oid = c.relnamespace \
              where n.nspname = $1 and c.relkind in ('r', 'p') \
              order by c.relname",
            &[&schema],
        )
        .await?;
    let mut tables = Vec::with_capacity(table_rows.len());
    for table_row in table_rows {
        let table: String = table_row.get(0);
        let sql = format!(
            "select count(*)::bigint from {}.{}",
            quote_identifier(&schema),
            quote_identifier(&table)
        );
        let count: i64 = client.query_one(&sql, &[]).await?.get(0);
        tables.push(json!({ "table": table, "count": count }));
    }

    Ok(json!({
        "ok": true,
        "client": "rust",
        "lambda": {
            "coldStart": invocation == 1,
            "invocationInEnvironment": invocation,
            "sealedCachePresent": fs::metadata(&cache_path).is_ok(),
        },
        "session": {
            "connected_as": row.get::<_, String>(0),
            "database": row.get::<_, String>(1),
            "current_schema": row.get::<_, String>(2),
            "ssl": row.get::<_, bool>(3),
            "version": row.get::<_, String>(4),
            "cipher": row.get::<_, String>(5),
            "client_dn": row.get::<_, String>(6),
            // Which certificate PostgreSQL saw: changes after a rotation.
            "client_serial": row.get::<_, String>(7),
        },
        "schema": schema,
        "tables": tables,
    }))
}

fn quote_identifier(identifier: &str) -> String {
    format!("\"{}\"", identifier.replace('"', "\"\""))
}

fn required(name: &str) -> Result<String, Error> {
    env::var(name).map_err(|_| format!("{name} is not set").into())
}

fn parse_target(target: &str) -> Result<(String, String), Error> {
    let (host, user) = target
        .split_once('/')
        .ok_or("PG_TARGET must be <pg_san>/<db_user>")?;
    if host.is_empty() || user.is_empty() || user.contains('/') {
        return Err("PG_TARGET must be <pg_san>/<db_user>".into());
    }
    Ok((host.to_string(), user.to_string()))
}
