mod bridge;
mod config;
mod delivery;
mod message;
mod receipt;
mod spam;
use anyhow::{Result, bail};

const HELP: &str = "Usage: mailbridge [run] COMMAND [arguments]
  start                      Start the mail gateway (also the default with no command)
  setup                      Run guided setup
  queue [list]               List queued and parked messages
  queue retry ID|--all       Requeue one parked message or all parked messages
  queue delete ID --yes      Delete a queue item
  plugins [list]             List installed plugins
  plugins bundled            List bundled Rust outbound providers
  plugins install|upgrade PACKAGE@VERSION
  plugins enable|disable|test|rollback|remove ID
  help                       Show this help";

fn runtime() -> Result<tokio::runtime::Runtime> {
    Ok(tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?)
}

fn run() -> Result<()> {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().is_some_and(|s| s == "run") {
        args.remove(0);
        if args.is_empty() {
            bail!("{HELP}")
        }
    }
    let command = if args.is_empty() {
        "start".into()
    } else {
        args.remove(0)
    };
    if args.first().is_some_and(|s| s == "--") {
        args.remove(0);
    }
    if matches!(command.as_str(), "help" | "-h" | "--help")
        || args.first().is_some_and(|s| s == "--help" || s == "-h")
    {
        println!("{HELP}");
        return Ok(());
    }
    match command.as_str() {
        "start" => {
            mailbridge_transport::load_extra_ca_certs();
            if let Some(contents) =
                mailbridge_env::read_optional(std::path::Path::new(".env"), true)?
            {
                for (key, value) in mailbridge_env::parse_env(&contents) {
                    if std::env::var_os(&key).is_none() && !value.contains('\0') {
                        // SAFETY: startup is single-threaded until the runtime is created below.
                        unsafe { std::env::set_var(key, value) };
                    }
                }
            }
            tracing_subscriber::fmt()
                .without_time()
                .with_target(false)
                .with_max_level(tracing_subscriber::filter::LevelFilter::WARN)
                .init();
            runtime()?.block_on(bridge::serve())
        }
        "provider-plugin" => {
            let [id] = args.as_slice() else {
                bail!("Expected one bundled provider ID")
            };
            if !mailbridge_providers::IDS.contains(&id.as_str()) {
                bail!("Unknown bundled provider")
            }
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?
                .block_on(mailbridge_providers::serve_stdio(id))?;
            Ok(())
        }
        "plugins" => {
            if args.iter().all(|arg| arg == "--system") {
                args.push("list".into())
            }
            runtime()?.block_on(mailbridge_plugins::run_admin(&args))
        }
        "queue" => {
            if args.iter().all(|arg| arg == "--system") {
                args.push("list".into())
            }
            mailbridge_store::run_queue_cli(&args, &config::app_dir())?;
            Ok(())
        }
        "setup" => mailbridge_setup::run_setup(&args, &config::app_dir()),
        _ => bail!("{HELP}"),
    }
}
fn main() {
    if let Err(error) = run() {
        eprintln!("[Mailbridge] {error:#}");
        std::process::exit(1)
    }
}
