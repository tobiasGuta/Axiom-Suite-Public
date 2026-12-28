---
layout: default
title: "Update and uninstall"
description: "Preserve a working project, rebuild a source checkout and remove Linux desktop integration."
nav_order: 15
---

# Update and uninstall

Before updating, save the project and make a separate full copy. Verify that the copy opens and contains the private material you expect. Record the current branch, revision and local rule files. A project backup does not include your entire user directory.

## Update a clean checkout

```sh
git status -sb
git log -1 --oneline
```

If the working tree has local changes, preserve them before updating. On the intended branch with its upstream configured, use a fast-forward update. Stop if Git reports a divergence.

```sh
git pull --ff-only
sha256sum -c v1/lib-pins.sha256
./test.sh && ./build.sh
./run.sh --inert
```

Check the restored scope, rule profile, notes and drafts on a copy before using your only project file. Refresh the Linux desktop entry with `./install-desktop.sh` if you moved the checkout or changed icons. The Git revision identifies the source. An old JAR can still be present until you rebuild.

## Remove a Linux user install

1. Close the application. Restore the client's proxy settings and remove temporary CA trust from test profiles.
2. Check `~/.local/share/applications/opensuite.desktop`. Remove the entry for this installation and its `opensuite.svg` and `opensuite.png` icons under `~/.local/share/icons/hicolor/` if no other installation uses them. A system installation uses the corresponding system directories.
3. Check for projects or recordings saved inside the checkout before removing the checkout itself.
4. Review remaining data separately. Saved `.osuite` files, `.bak` copies, `~/.opensuite/`, Java preferences and keyring entries can all outlive the application. Removing a launcher does not revoke certificate trust.

See [local data locations](projects.md#what-lives-outside-the-file) before deciding what to archive or remove.
