use anyhow::{Context, Result, bail};
use chrono::{Local, SecondsFormat};
use clap::{Parser, Subcommand};
use hex::ToHex as _;
use secret_query::{
    client::Client,
    crypto::SecretString,
    keyring::{self, CachedSession},
    socket,
};
use std::{
    env,
    process::{Command as ProcessCommand, ExitStatus},
    time::Duration,
};
use tokio::time;

const KEEP_ALIVE_INTERVAL: Duration = Duration::from_secs(30);

#[derive(Debug, Parser)]
#[command(version, about)]
struct Args {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Look up a secret by Secret Service attributes.
    Lookup {
        /// Attribute key/value pairs, for example: service github username alice.
        attributes: Vec<String>,
    },
    /// Look up a secret by Secret Service attributes and print the secret in hex encoding.
    LookupHex {
        /// Attribute key/value pairs, for example: service github username alice.
        attributes: Vec<String>,
    },
    /// Open a daemon-backed session and run a command inside its keyring session.
    OpenSession {
        /// Name of the session
        #[arg(short, long)]
        name: Option<String>,

        /// Command to run inside the session. Defaults to $SHELL, then /bin/sh.
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        command: Vec<String>,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt::init();

    let args = Args::parse();
    let client = Client::new();

    match args.command {
        Command::Lookup { attributes } => {
            let attrs = parse_attributes(attributes)?;
            let secret = client.lookup(attrs).await?;
            match SecretString::try_from(secret) {
                Ok(s) => print!("{}", s.as_str()),
                Err(err) => {
                    tracing::error!(error = %err, "secret is not a valid UTF-8 string; use LookupHex instead");
                }
            }
        }
        Command::LookupHex { attributes } => {
            let attrs = parse_attributes(attributes)?;
            let secret = client.lookup(attrs).await?;
            print!("{}", secret.data().encode_hex::<String>());
        }
        Command::OpenSession { name, command } => {
            keyring::join_anonymous_session_keyring()?;
            let name = name.unwrap_or_else(|| {
                format!(
                    "OpenSession-{}",
                    Local::now()
                        .to_utc()
                        .to_rfc3339_opts(SecondsFormat::Secs, true)
                )
            });
            let session = client.open_session(name).await?;
            tracing::info!(session_id = %session.session_id(), "opened secret-query session");
            let exit_code = run_session_command(&session, command);
            if let Err(err) = client.close_cached_session().await {
                tracing::error!(error = %err, "failed to close secret-query session");
            }
            std::process::exit(exit_code?);
        }
    }

    Ok(())
}

fn run_session_command(session: &CachedSession, command: Vec<String>) -> Result<i32> {
    let mut argv = if command.is_empty() {
        vec![env::var("SHELL").unwrap_or_else(|_| "/bin/sh".to_string())]
    } else {
        command
    };

    let program = argv.remove(0);
    let socket_path = socket::socket_path();
    let mut child = ProcessCommand::new(&program)
        .args(argv)
        .env("SECRET_QUERY_SOCK", socket_path.as_os_str())
        .spawn()
        .with_context(|| format!("failed to run session command {program}"))?;

    let session = session.clone();
    tokio::spawn(async move {
        let client = Client::new();
        loop {
            time::sleep(KEEP_ALIVE_INTERVAL).await;
            if let Err(err) = client.keep_alive(&session).await {
                tracing::error!(error = %err, "failed to keep secret-query session alive");
            }
        }
    });

    let status = child.wait().context("failed to wait for session command")?;
    session_exit_code(status)
}

fn session_exit_code(status: ExitStatus) -> Result<i32> {
    if let Some(code) = status.code() {
        return Ok(code);
    }

    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        if let Some(signal) = status.signal() {
            return Ok(128 + signal);
        }
    }

    bail!("session command exited without a status code")
}

fn parse_attributes(values: Vec<String>) -> Result<Vec<(String, String)>> {
    if values.is_empty() {
        bail!("lookup requires at least one attribute key/value pair");
    }
    if !values.len().is_multiple_of(2) {
        bail!("attributes must be supplied as key/value pairs");
    }

    Ok(values
        .as_chunks::<2>()
        .0
        .iter()
        .map(|chunk| (chunk[0].clone(), chunk[1].clone()))
        .collect())
}
