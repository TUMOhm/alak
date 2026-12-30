# Upgrading TUM-OpenSIEM

For appliances started with Docker Compose from a clone of this repository. The upgrade keeps your logs, users, cases, settings and keys: they are in Docker volumes, not in the program.

Watch for new versions on GitHub: **Watch → Custom → Releases**. Read the [`CHANGELOG.md`](../CHANGELOG.md) of every version you skip before you upgrade.

## Upgrade

Run this in the folder that you started the appliance from, with the version you want. On Windows use Git Bash, which comes with Git.

```bash
git fetch --tags
git checkout v2.1.2
./scripts/upgrade.sh
```

The script:

1. downloads the new version while the old one keeps running;
2. stops the appliance and copies its data to `upgrade-backups/<time>`;
3. starts the new version;
4. checks that it answers and that the log ledger is intact.

The appliance takes no logs from step 2 until the new version runs. How long depends on the amount of data. Syslog over UDP sent in that time is lost, so choose a quiet moment. You need free disk space for a compressed copy of all data.

If the backup fails, the old version starts again and nothing has changed.

**Keep the folder and its name.** Docker Compose names the data volumes after the folder, so a new clone in a folder with another name starts empty. Your data is not deleted: it stays in the volumes of the old name. If you must use another folder, set `COMPOSE_PROJECT_NAME` in its `.env` to the old project name, which `docker compose ls -a` shows, and copy your other `.env` settings too.

**`git checkout` refuses because you changed a file?** Keep your own settings in `.env` and `docker-compose.override.yml`; Git leaves both alone. Move your change there, run `git checkout -- <file>`, and try again. Detection rules that you made in the web console are stored with the data and stay. Do not put your own rules in `rules/`; see [`SIGMA_EXTERNAL_LOADER.md`](features/SIGMA_EXTERNAL_LOADER.md) for a folder of your own.

**Extra Compose files?** Name them all in `COMPOSE_FILE` (for example in `.env`), so that the script uses them too: `COMPOSE_FILE=docker-compose.yml:docker-compose.syslog-tls.yml` (on Windows, separate them with `;`).

## Go back

```bash
./scripts/upgrade.sh --restore upgrade-backups/<time>
```

This puts the copy back and prints the commands that start the version it belongs to. **Everything recorded since the backup is lost.**

## After the upgrade

- Keep the backup until you are sure, then delete it or move it somewhere safe. It holds your logs and encryption keys.
- Upgrade the agents too: download the new agent from the [release page](https://github.com/TUMOhm/alak/releases) and install it over the old one. For the single-file agent, stop it, replace the file and start it again.

## Helm

Back up the persistent volumes first, then run `helm upgrade` with the chart of the new version. The script does not cover Kubernetes.
