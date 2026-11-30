use sigmaos_luks::{LuksConfig, LuksManager};
use std::path::PathBuf;
use std::process;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 {
        eprintln!("Usage: {} <command> [args]", args[0]);
        eprintln!("Commands:");
        eprintln!("  register <device> - Register a LUKS device");
        eprintln!("  unregister <device> - Unregister a LUKS device");
        eprintln!("  list - List all LUKS devices");
        eprintln!("  format <device> - Format device with LUKS");
        eprintln!("  add-volume <device> <name> - Add encrypted volume");
        eprintln!("  remove-volume <device> <name> - Remove encrypted volume");
        eprintln!("  open <device> <name> - Open encrypted volume");
        eprintln!("  close <device> <name> - Close encrypted volume");
        eprintln!("  set-mount <device> <name> <path> - Set mount point");
        eprintln!("  list-volumes - List all encrypted volumes");
        eprintln!("  list-open - List open volumes");
        eprintln!("  is-luks <device> - Check if device is LUKS");
        eprintln!("  enable - Enable LUKS management");
        eprintln!("  disable - Disable LUKS management");
        eprintln!("  status - Show LUKS status");
        process::exit(1);
    }

    let state_path = dirs::state_dir()
        .map(|p| p.join("sigmaos/luks.json"))
        .unwrap_or_else(|| PathBuf::from("/var/lib/sigmaos/luks.json"));

    let mut manager = match LuksManager::new(state_path) {
        Ok(m) => m,
        Err(e) => {
            eprintln!("Failed to initialize LUKS manager: {}", e);
            process::exit(1);
        }
    };

    let result = match args[1].as_str() {
        "register" => {
            if args.len() < 3 {
                eprintln!("Usage: {} register <device>", args[0]);
                process::exit(1);
            }
            manager.register_device(args[2].clone())?;
            manager.save()?;
            println!("Device registered successfully");
            Ok(())
        }
        "unregister" => {
            if args.len() < 3 {
                eprintln!("Usage: {} unregister <device>", args[0]);
                process::exit(1);
            }
            let removed = manager.unregister_device(&args[2])?;
            if removed {
                manager.save()?;
                println!("Device unregistered successfully");
            } else {
                eprintln!("Device not found");
                process::exit(1);
            }
            Ok(())
        }
        "list" => {
            let devices = manager.list_devices();
            println!("LUKS Devices:");
            for device in devices {
                println!(
                    "  {}: LUKS={}, Volumes={}",
                    device.device_path,
                    device.is_luks,
                    device.volumes.len()
                );
            }
            Ok(())
        }
        "format" => {
            if args.len() < 3 {
                eprintln!("Usage: {} format <device>", args[0]);
                process::exit(1);
            }
            let config = LuksConfig::default();
            manager.format_device(&args[2], config)?;
            manager.save()?;
            println!("Device formatted successfully");
            Ok(())
        }
        "add-volume" => {
            if args.len() < 4 {
                eprintln!("Usage: {} add-volume <device> <name>", args[0]);
                process::exit(1);
            }
            let config = LuksConfig::default();
            let volume = manager.add_volume(&args[2], args[3].clone(), config)?;
            manager.save()?;
            println!("Volume '{}' added successfully", volume.name);
            Ok(())
        }
        "remove-volume" => {
            if args.len() < 4 {
                eprintln!("Usage: {} remove-volume <device> <name>", args[0]);
                process::exit(1);
            }
            let removed = manager.remove_volume(&args[2], &args[3])?;
            if removed {
                manager.save()?;
                println!("Volume removed successfully");
            } else {
                eprintln!("Volume not found");
                process::exit(1);
            }
            Ok(())
        }
        "open" => {
            if args.len() < 4 {
                eprintln!("Usage: {} open <device> <name>", args[0]);
                process::exit(1);
            }
            let opened = manager.open_volume(&args[2], &args[3])?;
            if opened {
                manager.save()?;
                println!("Volume opened successfully");
            } else {
                eprintln!("Volume not found");
                process::exit(1);
            }
            Ok(())
        }
        "close" => {
            if args.len() < 4 {
                eprintln!("Usage: {} close <device> <name>", args[0]);
                process::exit(1);
            }
            let closed = manager.close_volume(&args[2], &args[3])?;
            if closed {
                manager.save()?;
                println!("Volume closed successfully");
            } else {
                eprintln!("Volume not found");
                process::exit(1);
            }
            Ok(())
        }
        "set-mount" => {
            if args.len() < 5 {
                eprintln!("Usage: {} set-mount <device> <name> <path>", args[0]);
                process::exit(1);
            }
            let set = manager.set_mount_point(&args[2], &args[3], args[4].clone())?;
            if set {
                manager.save()?;
                println!("Mount point set successfully");
            } else {
                eprintln!("Volume not found");
                process::exit(1);
            }
            Ok(())
        }
        "list-volumes" => {
            let volumes = manager.list_volumes();
            println!("Encrypted Volumes:");
            for volume in volumes {
                println!(
                    "  {} on {} - Open: {} - Mount: {}",
                    volume.name,
                    volume.device,
                    volume.is_open,
                    volume.mount_point.as_deref().unwrap_or("none")
                );
            }
            Ok(())
        }
        "list-open" => {
            let volumes = manager.list_open_volumes();
            println!("Open Volumes:");
            for volume in volumes {
                println!(
                    "  {} on {} - Mount: {}",
                    volume.name,
                    volume.device,
                    volume.mount_point.as_deref().unwrap_or("none")
                );
            }
            Ok(())
        }
        "is-luks" => {
            if args.len() < 3 {
                eprintln!("Usage: {} is-luks <device>", args[0]);
                process::exit(1);
            }
            if manager.is_luks_device(&args[2]) {
                println!("{} is LUKS encrypted", args[2]);
            } else {
                println!("{} is not LUKS encrypted", args[2]);
            }
            Ok(())
        }
        "enable" => {
            manager.enable();
            manager.save()?;
            println!("LUKS management enabled");
            Ok(())
        }
        "disable" => {
            manager.disable();
            manager.save()?;
            println!("LUKS management disabled");
            Ok(())
        }
        "status" => {
            println!("LUKS Status:");
            println!("  Enabled: {}", manager.is_enabled());
            println!("  Devices: {}", manager.list_devices().len());
            println!("  Volumes: {}", manager.list_volumes().len());
            println!("  Open volumes: {}", manager.list_open_volumes().len());
            Ok(())
        }
        _ => {
            eprintln!("Unknown command: {}", args[1]);
            process::exit(1);
        }
    };

    result
}
