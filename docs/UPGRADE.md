# Upgrading ALAK

For appliances started with Docker Compose from a clone of this repository. The upgrade keeps your logs, users, cases, settings and keys: they are in Docker volumes, not in the program.

Watch for new versions on GitHub: **Watch → Custom → Releases**. Read the [`CHANGELOG.md`](../CHANGELOG.md) of every version you skip before you upgrade.

## Upgrade

Run this in the folder that you started the appliance from, with the version you want. On Windows use Git Bash, which comes with Git.

```bash
git fetch --tags
git checkout v3.0.0
./scripts/upgrade.sh
```

The script:

1. downloads the new version while the old one keeps running;
2. stops the appliance and copies its data to `upgrade-backups/<time>`;
3. starts the new version;
4. checks that it answers and that the log ledger is intact;
5. gives your settings in `.env` their new names, if they still begin with `TUM_`, and changes to the new names of the image and the containers.

**Settings that begin with `TUM_`:** from 3.0 they begin with `ALAK_`, for example `ALAK_ADMIN_PASSWORD`. The old names keep working, in `.env`, in your shell and for the agents. If both are set, the new name counts. The script renames only what this version knows, leaves the values alone and keeps a copy of your old `.env` in the backup folder. If a Compose file of your own still uses an old name, it changes nothing and says so.

**Image and containers:** from 3.0 `docker ps` shows `alak` and `alak-clickhouse`, and the image `ghcr.io/tumohm/alak`. You need not do anything: the upgrade changes both, and adds `ALAK_IMAGE` to `.env`. Each release is published under the old name `ghcr.io/tumohm/tum-opensiem` too, and is the same image. If a container called `alak` belongs to another appliance on the same computer, the new ones are named after your project instead (`ALAK_CONTAINER_NAME` in `.env`). Your own scripts that call the container by its old name need the new one; `docker compose exec tum-siem-appliance ...` works as before, as do the names of the folder, the volumes and the services.

The appliance takes no logs from step 2 until the new version runs. How long depends on the amount of data. Syslog over UDP sent in that time is lost, so choose a quiet moment. You need free disk space for a compressed copy of all data.

With many logs the new version takes a while to start, because it reads the log ledger of the day first: about a minute for some million logs, longer on a slow disk. The script waits up to 15 minutes for the start, and as long again for the check of the ledger. For a very large ledger set more seconds: `ALAK_START_TIMEOUT=3600 ./scripts/upgrade.sh`. The update button in the web console always waits 15 minutes. A new version that crashes three times is given up sooner.

**From 2.1.0 or older:** those versions gave the data volumes fixed names. The script writes these names to `.env` (`ALAK_CH_DATA_VOLUME`, `ALAK_WORM_VOLUME`), so that the new version uses the same data. Keep these lines.

If the backup fails, the old version starts again and nothing has changed.

**Keep the folder and its name.** Docker Compose names the data volumes after the folder, so a new clone in a folder with another name starts empty. Your data is not deleted: it stays in the volumes of the old name. If you must use another folder, set `COMPOSE_PROJECT_NAME` in its `.env` to the old project name, which `docker compose ls -a` shows, and copy your other `.env` settings too.

**`git checkout` refuses because you changed a file?** Keep your own settings in `.env` and `docker-compose.override.yml`; Git leaves both alone. Move your change there, run `git checkout -- <file>`, and try again. Detection rules that you made in the web console are stored with the data and stay. Do not put your own rules in `rules/`; see [`SIGMA_EXTERNAL_LOADER.md`](features/SIGMA_EXTERNAL_LOADER.md) for a folder of your own.

**Extra Compose files?** Name them all in `COMPOSE_FILE` (for example in `.env`), so that the script uses them too: `COMPOSE_FILE=docker-compose.yml:docker-compose.syslog-tls.yml` (on Windows, separate them with `;`).

## Data missing after 2.1.1

An upgrade from 2.1.0 or older to 2.1.1 started with new, empty volumes. The old data was not deleted. If this command shows `tum_siem_worm_storage`, it is still there:

```bash
docker volume ls --filter name=tum_siem_
```

To use it again, add these lines to `.env` and run `docker compose up -d`:

```bash
ALAK_CH_DATA_VOLUME=tum_siem_clickhouse_data
ALAK_WORM_VOLUME=tum_siem_worm_storage
```

The appliance then shows the older data. What it recorded since that upgrade stays in the volumes that it used until now, but the two cannot be joined. To go back to the newer data, remove the lines and run the command again.

## Upgrade from the web console

From 2.2.0 an administrator can start an upgrade under **Settings → Updates**. It needs a small helper on the server, installed once in the folder that you started the appliance from:

```bash
sudo ./scripts/updater.sh install
```

Then press **Check for a new version**, read what is new, enter your password and start the update. The console contacts GitHub only when you press that button.

- **What it does:** the same as `scripts/upgrade.sh`, backup included. If the new version does not start properly, the helper puts the old version and its data back by itself. Logs that the new version took in the meantime are then lost.
- **What the console can do:** it has no access to Docker. It can only leave the number of a version. The helper installs it only if it is a published release, newer than the running version, and the downloaded image is exactly the one that the release built.
- **Record:** who asked for an update, and how it ended, are in the audit ledger.
- **Who can start it:** an administrator of the platform with a local password. Accounts that sign in with SSO cannot.
- **Where it works:** Linux with systemd and `curl`, started from a `git clone` with the published image. On Windows, on Kubernetes, and with an image of your own, the console shows the commands instead.
- **Extra Compose files** must be named in `COMPOSE_FILE` in `.env`; the helper does not see your shell's settings.

What the helper did: `journalctl -u alak-updater`. To remove it: `sudo ./scripts/updater.sh uninstall`.

## Go back

```bash
./scripts/upgrade.sh --restore upgrade-backups/<time>
```

This puts the copy back, with the `.env` of that time, and prints the commands that start the version it belongs to. **Everything recorded since the backup is lost.**

## Agents on your computers

From 3.0 on, the console updates the agents. After you updated the server, open **Endpoints** and press **Update agents**:

- One in ten computers, five at most, goes first. The others follow once those have run the new version well for ten minutes.
- The update stops by itself when one of the first computers fails, or later when several do. The page names the computer and the reason. An agent that does not reach the server within two minutes puts the earlier version back.
- **Update agents automatically** does the same without the button after each server update. It is off until you turn it on.
- An agent installs only a release that was signed when it was published, and never an older version, so somebody who takes over the server cannot use this to install other programs. The computers download from your server, not from the Internet.

This needs the released container image. A server built from source carries no agent programs and shows no update.

### Agents of 2.x: once by hand

Agents of 2.x keep working with the new server, but cannot update themselves. The **Endpoints** page lists them, with a command to copy. Or download the agent of the release on that computer and run it with `--upgrade`, on Linux as root, on Windows as Administrator:

```bash
sudo ./alak-agent-<ver>-linux-x64 --upgrade
```

```powershell
.\alak-agent-<ver>-win-x64.exe --upgrade
```

It needs no token and is the same for every computer, so Ansible or Group Policy can run it. The agent keeps its settings and identity and moves to the ALAK names (service `alak-agent`, task `AlakAgent`). If it does not reach the server within two minutes, the earlier agent is put back. An agent installed from the `.msi` is updated with the new `.msi` first; `--upgrade` then updates the one that runs in the background.

## After the upgrade

- Keep the backup until you are sure, then delete it or move it somewhere safe. It holds your logs and encryption keys.
- Update the agents too: see [Agents on your computers](#agents-on-your-computers).

## Helm

Back up the persistent volumes first, then run `helm upgrade` with the chart of the new version. The script does not cover Kubernetes. With `helm upgrade --wait`, add `--timeout 20m`: with many logs the server needs longer to start than the 5 minutes that Helm waits by default.
