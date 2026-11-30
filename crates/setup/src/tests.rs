//! Exercise the real native wizard against temporary files and the v1 installer.
use super::*;
use std::{
    cell::RefCell,
    io::{BufReader, Read},
    process::Command,
    rc::Rc,
};
#[path = "../../plugins/tests/support/mod.rs"]
mod support;
use support::fixture;

struct Output(Rc<RefCell<String>>);
impl Write for Output {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        self.0.borrow_mut().push_str(&String::from_utf8_lossy(b));
        Ok(b.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
struct Answers<F> {
    transcript: Rc<RefCell<String>>,
    seen: usize,
    answer: F,
}
impl<F: FnMut(&str) -> String> Read for Answers<F> {
    fn read(&mut self, dst: &mut [u8]) -> io::Result<usize> {
        let current = self.transcript.borrow();
        let prompt = current[self.seen..].trim().lines().last().unwrap_or("");
        let answer = (self.answer)(prompt);
        self.seen = current.len();
        let line = format!("{answer}\n");
        dst[..line.len()].copy_from_slice(line.as_bytes());
        Ok(line.len())
    }
}
fn app() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

#[cfg(unix)]
#[test]
fn changing_system_data_dir_keeps_the_packaged_plugin_directory() {
    let cwd = Path::new("/etc/mailbridge");
    let mut existing = Env::from([("DATA_DIR".into(), "/srv/mailbridge/data".into())]);
    let paths = Paths::new(cwd, true, &existing);
    assert_eq!(paths.queue, Path::new("/srv/mailbridge/data/queue"));
    assert_eq!(paths.plugin_dir, Path::new("/var/lib/mailbridge/plugins"));
    assert_eq!(
        paths.runtime["MAILBRIDGE_PLUGIN_DIR"],
        "/var/lib/mailbridge/plugins"
    );

    existing.insert("MAILBRIDGE_PLUGIN_DIR".into(), "/srv/plugins".into());
    assert_eq!(
        Paths::new(cwd, true, &existing).plugin_dir,
        Path::new("/srv/plugins")
    );
}
fn answers(cwd: &Path, mut reply: impl FnMut(&str) -> Option<String>) -> Result<String> {
    let transcript = Rc::new(RefCell::new(String::new()));
    let mut output = Output(transcript.clone());
    let mut input = BufReader::new(Answers {
        transcript: transcript.clone(),
        seen: 0,
        answer: |label: &str| {
            reply(label).unwrap_or_else(|| {
                if label.starts_with("Overwrite ") {
                    "yes".into()
                } else {
                    String::new()
                }
            })
        },
    });
    wizard(
        cwd,
        &app(),
        false,
        &mut Prompt {
            input: &mut input,
            output: &mut output,
        },
    )?;
    Ok(transcript.take())
}

#[test]
fn fresh_setup_and_legacy_rerun_preserve_node_decryptable_secrets() {
    let temp = fixture();
    let dir = temp.path();
    let transcript = answers(dir, |_| None).unwrap();
    let text = fs::read_to_string(dir.join(".env")).unwrap();
    let env = parse_env(&text);
    let worker = fs::read_to_string(dir.join("wrangler.toml")).unwrap();
    assert_eq!(env["MAILBRIDGE_BEHAVIOR_PROFILE"], "modern");
    assert_eq!(env["SPAMC_FAIL_OPEN"], "false");
    assert_eq!(env["SMTP_RELAY_ENABLED"], "false");
    assert_eq!(env["MAILBRIDGE_PLUGIN_DIR"], "/app/data/plugins");
    assert!(worker.contains("dead_letter_queue = \"mailbridge-inbound-dead-letter\""));
    assert!(worker.contains("crons = [\"*/30 * * * *\"]"));
    let pin = deploy::package(&app()).unwrap();
    assert!(transcript.contains(&format!(
        "--yes {pin} queues create mailbridge-inbound-dead-letter"
    )));
    assert!(transcript.contains("secret put MAILBRIDGE_PUBLIC_KEY_PEM"));
    assert!(transcript.contains("docker compose up -d --build"));
    assert!(transcript.contains("Worker deployment skipped"));
    assert!(!transcript.contains(&env["WEBHOOK_SECRET"]));
    assert_ne!(env["WEBHOOK_SECRET"], env["CLOUDFLARE_SEND_WEBHOOK_SECRET"]);
    assert!(dir.join("data/queue").is_dir());
    let public = dir.join("secrets/mailbridge-r2-public.pem");
    let private = dir.join("secrets/mailbridge-r2-private.pem");
    let status=Command::new("node").arg("-e").arg("const c=require('node:crypto'),fs=require('node:fs'),[pub,priv]=process.argv.slice(1),v=Buffer.from('mailbridge');if(!v.equals(c.privateDecrypt(fs.readFileSync(priv), c.publicEncrypt(fs.readFileSync(pub),v))))process.exit(1)").arg(&public).arg(&private).status().unwrap();
    assert!(status.success());
    let before = fs::read(&private).unwrap();
    let original = text
        .lines()
        .filter(|l| !l.starts_with("MAILBRIDGE_BEHAVIOR_PROFILE="))
        .collect::<Vec<_>>()
        .join("\n")
        + "\nLEGACY_SETTING=`single ' and double \" quotes`\n";
    fs::write(dir.join(".env"), &original).unwrap();
    answers(dir, |_| None).unwrap();
    let after = fs::read_to_string(dir.join(".env")).unwrap();
    assert!(after.starts_with(&original));
    let after = parse_env(&after);
    assert_eq!(after["MAILBRIDGE_BEHAVIOR_PROFILE"], "legacy");
    assert_eq!(after["QUEUE_MASTER_KEY"], env["QUEUE_MASTER_KEY"]);
    assert_eq!(after["WEBHOOK_SECRET"], env["WEBHOOK_SECRET"]);
    assert_eq!(fs::read(&private).unwrap(), before);
    fs::remove_file(&private).unwrap();
    assert!(
        answers(dir, |_| None)
            .unwrap_err()
            .to_string()
            .contains("restore the pair")
    );
    assert!(!private.exists());
}

#[test]
fn stale_environment_or_missing_queue_key_never_replaces_protected_files() {
    let temp = fixture();
    let dir = temp.path();
    let queue = dir.join("custom/queue");
    fs::create_dir_all(&queue).unwrap();
    fs::write(queue.join("old.eml"), "encrypted fixture").unwrap();
    let env = dir.join(".env");
    fs::write(&env, "DATA_DIR=/app/data/../custom\n").unwrap();
    let e = answers(dir, |_| None).unwrap_err();
    assert!(e.to_string().contains("original QUEUE_MASTER_KEY"), "{e}");
    assert!(!dir.join("secrets").exists());
    fs::remove_file(queue.join("old.eml")).unwrap();
    let e = answers(dir, |label| {
        if label.starts_with("Cloudflare Queue name") {
            fs::write(&env, "EXTERNAL_CHANGE=yes\n").unwrap();
        }
        None
    })
    .unwrap_err();
    assert!(e.to_string().contains("Configuration changed"), "{e}");
    assert_eq!(fs::read_to_string(&env).unwrap(), "EXTERNAL_CHANGE=yes\n");
    assert!(!dir.join("secrets").exists());
    assert!(!dir.join("data/plugins.lock.json.operation").exists());
}

fn fixture_cli(path: &Path, command: &str, args: &[&str]) {
    let res = Command::new("node")
        .arg(app().join("crates/plugins/tests/fixtures/install.cjs"))
        .arg(path)
        .arg(command)
        .args(args)
        .output()
        .unwrap();
    assert!(
        res.status.success(),
        "{}",
        String::from_utf8_lossy(&res.stderr)
    );
}

#[test]
fn selected_release_is_validated_under_the_registry_writer_lock() {
    let temp = fixture();
    let dir = temp.path();
    let data = dir.join("data");
    fs::create_dir_all(&data).unwrap();
    fixture_cli(
        &data,
        "install",
        &["late@1.0.0", "provider", "", "100", "fail-closed"],
    );
    let run = |change: bool| {
        answers(dir, |label| {
            if change && label.starts_with("Cloudflare Queue name") {
                fixture_cli(&data, "remove", &["late"]);
            }
            [
                ("Outbound provider", "community"),
                (
                    "Exact npm package/version for provider plugin",
                    "late@1.0.0",
                ),
                ("late TOKEN", "fixture-setup-secret"),
            ]
            .into_iter()
            .find(|(prefix, _)| label.starts_with(prefix))
            .map(|(_, answer)| answer.into())
        })
    };
    assert!(run(true).is_err());
    assert!(!dir.join(".env").exists());
    assert!(!dir.join("secrets").exists());
    fixture_cli(
        &data,
        "install",
        &["late@1.0.0", "provider", "", "100", "fail-closed"],
    );
    let transcript = run(false).unwrap();
    assert!(!transcript.contains("fixture-setup-secret"));
    let env = parse_env(&fs::read_to_string(dir.join(".env")).unwrap());
    assert_eq!(env["RELAY_UPSTREAM_PROVIDER"], "late");
    assert_eq!(env["MAILBRIDGE_PLUGIN_LATE_TOKEN"], "fixture-setup-secret");
    let lock: Value =
        serde_json::from_slice(&fs::read(data.join("plugins.lock.json")).unwrap()).unwrap();
    assert_eq!(lock["plugins"]["late"]["enabled"], true);
}

#[test]
fn portable_env_values_round_trip_in_both_node_dotenv_parsers() {
    let cases = [
        "C:\\Users\\A Person\\new",
        "a \"quote\" # value",
        "first\nINJECTED=yes\nlast",
        "$LITERAL $OTHER",
        "a ' quote",
        "a \\n literal",
    ];
    let encoded: Vec<_> = cases
        .iter()
        .map(|s| json!([s, env_value(s).unwrap()]))
        .collect();
    let status=Command::new("node").current_dir(app()).args(["-e","const {parse}=require('dotenv');for(const [v,e] of JSON.parse(process.argv[1]))for(const fast of [true,false]){const p=parse('KEY='+e+'\\nBOUNDARY=yes\\n',{fast});if(p.KEY!==v||Object.keys(p).length!==2)process.exit(1)}",&json!(encoded).to_string()]).status().unwrap();
    assert!(status.success());
    assert!(env_value("both ' and \"").is_err());
    assert!(env_value("x\r\ny").is_err());
}

#[cfg(unix)]
#[test]
fn deployment_uses_pinned_wrangler_with_secrets_on_stdin() {
    let temp = fixture();
    let cwd = temp.path();
    let executable = app().join("crates/setup/tests/fixtures/wrangler.sh");
    let worker = Worker {
        name: "fixture".into(),
        main: "worker.js".into(),
        date: "2026-10-21".into(),
        bucket: "bucket".into(),
        queue: "queue".into(),
        dead_letter: Some("dead".into()),
        sweep: true,
    };
    let env = Env::from([
        ("WEBHOOK_SECRET".into(), "fixture-inbound".into()),
        (
            "CLOUDFLARE_SEND_WEBHOOK_SECRET".into(),
            "fixture-outbound".into(),
        ),
    ]);
    let deploy = Deployment {
        npx: executable.to_str().unwrap(),
        cwd,
        package: deploy::package(&app()).unwrap(),
        worker: &worker,
        env: &env,
        public_key: "PUBLIC-FIXTURE",
        public_path: &cwd.join("public.pem"),
    };
    let mut output = Vec::new();
    deploy.deploy(&mut output).unwrap();
    let calls = fs::read_to_string(cwd.join("invocations")).unwrap();
    let lines: Vec<_> = calls.lines().collect();
    assert_eq!(lines.len(), 7);
    assert!(
        lines
            .iter()
            .all(|line| line.starts_with(&format!("--yes {} --config ", deploy.package)))
    );
    assert!(lines[2].ends_with("queues create dead"));
    assert!(lines[6].ends_with(" deploy"));
    assert_eq!(
        fs::read_to_string(cwd.join("uploads")).unwrap(),
        "fixture-inbound\nfixture-outbound\nPUBLIC-FIXTURE\n"
    );
    assert!(!calls.contains("fixture-inbound") && !calls.contains("fixture-outbound"));
}

#[test]
fn custom_legacy_1024_bit_pkcs1_key_is_reused_by_setup() {
    let temp = fixture();
    let dir = temp.path();
    let private = dir.join("secrets/old.pem");
    fs::create_dir_all(private.parent().unwrap()).unwrap();
    let generated=Command::new("node").args(["-e","const c=require('node:crypto'),f=require('node:fs');const pair=c.generateKeyPairSync('rsa',{modulusLength:1024});f.writeFileSync(process.argv[1],pair.privateKey.export({format:'pem',type:'pkcs1'}));process.stdout.write(pair.publicKey.export({format:'pem',type:'spki'}));"]).arg(&private).output().unwrap();
    assert!(generated.status.success());
    fs::write(
        dir.join(".env"),
        "MAILBRIDGE_PRIVATE_KEY_PATH=/app/secrets/old.pem\n",
    )
    .unwrap();
    let before = fs::read(&private).unwrap();
    let transcript = answers(dir, |_| None).unwrap();
    assert_eq!(fs::read(&private).unwrap(), before);
    assert_eq!(
        fs::read(dir.join("secrets/mailbridge-active-public.pem")).unwrap(),
        generated.stdout
    );
    assert!(!dir.join("secrets/mailbridge-r2-private.pem").exists());
    assert!(!transcript.contains("BEGIN RSA PRIVATE KEY"));
}

#[test]
fn bundled_provider_setup_saves_only_its_scoped_fields_without_an_npm_release() {
    let root = fixture();
    let transcript = answers(root.path(), |label| {
        [
            ("Outbound provider", "bundled:resend"),
            ("bundled:resend API_KEY", "fixture-api-key"),
        ]
        .into_iter()
        .find(|(prefix, _)| label.starts_with(prefix))
        .map(|(_, answer)| answer.into())
    })
    .unwrap();
    assert!(!transcript.contains("Exact npm package"));
    assert!(!transcript.contains("fixture-api-key"));
    let env = parse_env(&fs::read_to_string(root.path().join(".env")).unwrap());
    assert_eq!(env["RELAY_UPSTREAM_PROVIDER"], "bundled:resend");
    assert_eq!(env["MAILBRIDGE_PLUGIN_RESEND_API_KEY"], "fixture-api-key");
}
