use clap::{Parser, Subcommand};
use std::io::Read;

#[derive(Parser)]
#[command(name = "mlsgit", about = "End-to-end encrypted git using MLS")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Initialize mlsgit in a git repository
    Init {
        /// Your display name
        #[arg(long)]
        name: String,
    },
    /// Join an mlsgit-enabled repository
    Join {
        /// Your display name (required for initial join)
        #[arg(long)]
        name: Option<String>,
    },
    /// Welcome a pending member into the group
    Welcome {
        /// Member ID to welcome
        member_id: String,
    },
    /// Remove a member from the group
    Remove {
        /// Member ID to remove
        member_id: String,
    },
    /// List pending join requests
    Review,
    /// List group members
    Ls,
    /// Compute and sign Merkle root over encrypted files
    Seal,
    /// Verify Merkle root and signature
    Verify,
    /// Sync local state (fetch, process MLS commits, re-decrypt)
    Sync,
    /// Git filter operations (used internally by git)
    #[command(hide = true)]
    Filter {
        #[command(subcommand)]
        command: FilterCommands,
    },
}

#[derive(Subcommand)]
enum FilterCommands {
    /// Clean filter (plaintext -> ciphertext)
    Clean {
        /// File path being filtered
        file_path: String,
    },
    /// Smudge filter (ciphertext -> plaintext)
    Smudge {
        /// File path being filtered
        file_path: String,
    },
}

fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();

    match cli.command {
        Commands::Init { name } => {
            let root = mlsgit_core::git::find_git_root(None)?;
            mlsgit_core::ops::init::init(&root, &name)
        }
        Commands::Join { name } => {
            let root = mlsgit_core::git::find_git_root(None)?;
            mlsgit_core::ops::join::join(&root, name.as_deref())
        }
        Commands::Welcome { member_id } => {
            let root = mlsgit_core::git::find_git_root(None)?;
            mlsgit_core::ops::welcome::welcome(&root, &member_id)
        }
        Commands::Remove { member_id } => {
            let root = mlsgit_core::git::find_git_root(None)?;
            mlsgit_core::ops::remove::remove(&root, &member_id)
        }
        Commands::Review => {
            let root = mlsgit_core::git::find_git_root(None)?;
            mlsgit_core::ops::review::review(&root)
        }
        Commands::Ls => {
            let root = mlsgit_core::git::find_git_root(None)?;
            mlsgit_core::ops::ls::ls(&root)
        }
        Commands::Seal => {
            let root = mlsgit_core::git::find_git_root(None)?;
            mlsgit_core::ops::seal::seal(&root)
        }
        Commands::Verify => {
            let root = mlsgit_core::git::find_git_root(None)?;
            mlsgit_core::ops::verify::verify(&root)
        }
        Commands::Sync => {
            let root = mlsgit_core::git::find_git_root(None)?;
            mlsgit_core::ops::sync::sync(&root)
        }
        Commands::Filter { command } => {
            let root = mlsgit_core::git::find_git_root(None)?;
            let paths = mlsgit_core::paths::MlsGitPaths::new(&root);

            match command {
                FilterCommands::Clean { file_path } => {
                    let mut stdin_data = Vec::new();
                    std::io::stdin().read_to_end(&mut stdin_data)?;
                    let output = mlsgit_core::filter::clean(&file_path, &stdin_data, &paths)?;
                    use std::io::Write;
                    std::io::stdout().write_all(&output)?;
                    Ok(())
                }
                FilterCommands::Smudge { file_path } => {
                    let mut stdin_data = Vec::new();
                    std::io::stdin().read_to_end(&mut stdin_data)?;
                    let output = mlsgit_core::filter::smudge(&file_path, &stdin_data, &paths)?;
                    use std::io::Write;
                    std::io::stdout().write_all(&output)?;
                    Ok(())
                }
            }
        }
    }
}
