//! SigmaOS-domain-blocker — DNS blocklist CLI.
//!
//! Commands (state at --file PATH or $XDG_DATA_HOME/sigmaos/blocklist.json):
//!   add <domain> [--cat ads|malware|social|name]   remove <domain>
//!   enable|disable|toggle <domain>                 list [--cat C] [--all]
//!   whitelist add|remove|list <domain>             hosts [--ip IP]
//!   apply <hosts-file> [--write]                   unapply <hosts-file> [--write]
//!   parse <hosts-file>                             clear

use sigmaos_domain_blocker::{Blocklist, Category, Domain};
use std::path::PathBuf;
use std::process::ExitCode;

fn state_path() -> PathBuf {
    std::env::var("XDG_DATA_HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|_| {
            PathBuf::from(std::env::var("HOME").unwrap_or_default()).join(".local/share")
        })
        .join("sigmaos/blocklist.json")
}

fn load(path: &PathBuf) -> Blocklist {
    std::fs::read_to_string(path)
        .ok()
        .and_then(|_| Blocklist::load_from(path).ok())
        .unwrap_or_default()
}

fn dom(s: &str) -> Result<Domain, String> {
    Domain::new(s).map_err(|e| e.to_string())
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut path = state_path();
    let mut rest = Vec::new();
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--file" && i + 1 < args.len() {
            path = PathBuf::from(&args[i + 1]);
            i += 2;
        } else {
            rest.push(args[i].clone());
            i += 1;
        }
    }
    if rest.is_empty() {
        eprintln!("usage: domain-blocker [--file PATH] add|remove|enable|disable|toggle|list|whitelist|hosts|apply|unapply|parse|clear ...");
        return ExitCode::from(2);
    }
    let fail = |e: String| {
        eprintln!("error: {e}");
        ExitCode::FAILURE
    };
    let mut bl = load(&path);
    let persist = |b: &Blocklist| -> Result<(), String> {
        if let Some(p) = path.parent() {
            std::fs::create_dir_all(p).map_err(|e| e.to_string())?;
        }
        b.save_to(&path).map_err(|e| e.to_string())
    };
    let cmd = rest[0].as_str();
    let code = match cmd {
        "add" => {
            let Some(d) = rest.get(1) else {
                return ExitCode::from(2);
            };
            let mut cat = Category::Ads;
            let mut j = 2;
            while j < rest.len() {
                if rest[j] == "--cat" {
                    if let Some(c) = rest.get(j + 1) {
                        cat = Category::parse(c.strip_prefix("custom:").unwrap_or(c));
                    }
                    j += 2;
                } else {
                    j += 1;
                }
            }
            match dom(d).and_then(|dd| bl.add(dd, cat.clone()).map_err(|e| e.to_string())) {
                Ok(()) => match persist(&bl) {
                    Ok(()) => {
                        println!("blocked {d} ({cat})");
                        ExitCode::SUCCESS
                    }
                    Err(e) => fail(e),
                },
                Err(e) => fail(e),
            }
        }
        "remove" => {
            let Some(d) = rest.get(1) else {
                return ExitCode::from(2);
            };
            match dom(d).and_then(|dd| bl.remove(&dd).map_err(|e| e.to_string())) {
                Ok(()) => match persist(&bl) {
                    Ok(()) => {
                        println!("unblocked {d}");
                        ExitCode::SUCCESS
                    }
                    Err(e) => fail(e),
                },
                Err(e) => fail(e),
            }
        }
        "enable" | "disable" | "toggle" => {
            let Some(d) = rest.get(1) else {
                return ExitCode::from(2);
            };
            let r = dom(d).and_then(|dd| {
                let res = match cmd {
                    "enable" => bl.enable(&dd).map(|_| true),
                    "disable" => bl.disable(&dd).map(|_| false),
                    _ => bl.toggle(&dd),
                };
                res.map_err(|e| e.to_string())
            });
            match r {
                Ok(_) => match persist(&bl) {
                    Ok(()) => {
                        println!("{cmd} {d} ok");
                        ExitCode::SUCCESS
                    }
                    Err(e) => fail(e),
                },
                Err(e) => fail(e),
            }
        }
        "list" => {
            let cat_filter = rest
                .iter()
                .position(|s| s == "--cat")
                .and_then(|i| rest.get(i + 1))
                .cloned();
            let mut entries: Vec<_> = bl.entries().collect();
            entries.sort_by(|a, b| a.domain.cmp(&b.domain));
            for e in entries {
                if let Some(c) = &cat_filter {
                    if e.category.to_string() != *c
                        && !(c == "custom" && matches!(e.category, Category::Custom(_)))
                    {
                        continue;
                    }
                }
                println!(
                    "{:<40} {:<12} {}",
                    e.domain.as_str(),
                    e.category,
                    if e.enabled { "on " } else { "off" }
                );
            }
            ExitCode::SUCCESS
        }
        "whitelist" => {
            let Some(sub) = rest.get(1).map(String::as_str) else {
                return ExitCode::from(2);
            };
            match sub {
                "add" | "remove" => {
                    let Some(d) = rest.get(2) else {
                        return ExitCode::from(2);
                    };
                    match dom(d) {
                        Ok(dd) => {
                            if sub == "add" {
                                bl.whitelist_add(dd);
                            } else {
                                bl.whitelist_remove(&dd);
                            }
                            match persist(&bl) {
                                Ok(()) => {
                                    println!("whitelist {sub} {d}");
                                    ExitCode::SUCCESS
                                }
                                Err(e) => fail(e),
                            }
                        }
                        Err(e) => fail(e),
                    }
                }
                "list" => {
                    for d in bl.whitelist() {
                        println!("{}", d.as_str());
                    }
                    ExitCode::SUCCESS
                }
                _ => ExitCode::from(2),
            }
        }
        "hosts" => {
            if let Some(ip) = rest
                .iter()
                .position(|s| s == "--ip")
                .and_then(|i| rest.get(i + 1).cloned())
            {
                bl.redirect_ip = ip;
            }
            print!("{}", bl.generate_hosts_block());
            ExitCode::SUCCESS
        }
        "apply" | "unapply" => {
            let Some(f) = rest.get(1) else {
                return ExitCode::from(2);
            };
            let existing = match std::fs::read_to_string(f) {
                Ok(t) => t,
                Err(e) => return fail(format!("{f}: {e}")),
            };
            let new = if cmd == "apply" {
                bl.apply_to_hosts(&existing)
            } else {
                bl.remove_from_hosts(&existing)
            };
            if rest.iter().any(|s| s == "--write") {
                match std::fs::write(f, &new) {
                    Ok(()) => {
                        println!("{cmd} written to {f}");
                        ExitCode::SUCCESS
                    }
                    Err(e) => fail(format!("{f}: {e}")),
                }
            } else {
                println!("{new}");
                ExitCode::SUCCESS
            }
        }
        "parse" => {
            let Some(f) = rest.get(1) else {
                return ExitCode::from(2);
            };
            let content = match std::fs::read_to_string(f) {
                Ok(t) => t,
                Err(e) => return fail(format!("{f}: {e}")),
            };
            for d in bl.parse_managed_domains(&content) {
                println!("{}", d.as_str());
            }
            ExitCode::SUCCESS
        }
        "clear" => {
            bl = Blocklist::new();
            match persist(&bl) {
                Ok(()) => {
                    println!("cleared");
                    ExitCode::SUCCESS
                }
                Err(e) => fail(e),
            }
        }
        _ => {
            eprintln!("unknown command: {cmd}");
            ExitCode::from(2)
        }
    };
    code
}
