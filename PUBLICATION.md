# Preparing an Axiom Suite release

Axiom Suite is an independent modification of [Open Suite](https://github.com/open-web-security/open-suite).
Keep the original notices and contributor list with each distribution. Add
a dated account of the changes to [CHANGES.md](CHANGES.md). Update the date
in the README when preparing a new snapshot. Record the original revision
if it can be verified from the import.

## Before making the project public

- Review the name in the countries where you plan to distribute. Another
  [software product uses Axiom Suite](https://digitalmarque.com/solutions/axiom/).
  The working name is provisional. The earlier splash was replaced in the working tree. Older commits and
  releases can still contain it. Keep those private when preparing a clean
  public repository. Verify the rights to retained assets and new dependencies.
- Decide which history to expose. A clean source archive has no Git history.
  Changing visibility on an existing repository exposes much more. Review
  every branch and tag, commit emails, old reviews, pull requests, issues,
  releases, wiki pages, Actions logs and artifacts. Check the default branch
  against the intended release. [GitHub visibility guidance](https://docs.github.com/en/repositories/managing-your-repositorys-settings-and-features/managing-repository-settings/setting-repository-visibility).
- Review the tree and history for private material. With Gitleaks v8,
  use `gitleaks git --redact=100 --log-opts="--all" .` and run
  `gitleaks dir --redact=100` on the extracted source directory.
  Check matches locally. Test credentials can resemble real ones. Rotate
  any actual exposed secrets and remove private records before publishing.
  Inspect images and archives separately. Keep audit output private.
- Set up and test the reporting channel below. Review workflows, token
  permissions and repository settings. The weekly component check can
  open issues. The website job uploads an artifact. Hosting the site at
  the configured Pages URL is a separate step.
- Check the About dialog, proxy start page, update links and handbook.
  Verify that a user can get the matching source without signing in.
  If users interact with the modified program remotely, make the source
  offer prominent and accessible to those users as well. A link shown
  only to the local desktop operator may not reach them.

## Check the public destination and reporting channel

Keep the development history private. Start the public repository from a
reviewed snapshot. A new name avoids redirecting existing clones to a
different project. If you reuse a name, update all private clones, automation
and release remotes first. GitHub warns that [reusing a name breaks the old
redirect](https://docs.github.com/en/repositories/creating-and-managing-repositories/renaming-a-repository).
Check the destination in the application, site, issue templates and release
script before distributing anything.

1. On the public repository, [enable private vulnerability reporting](https://docs.github.com/en/code-security/how-tos/report-and-fix-vulnerabilities/configure-vulnerability-reporting/configure-for-a-repository).
   Check that the maintainer receives security notifications. The form in
   `.github/VULNERABILITY_REPORT.yml` only supplies the questions.
2. Run `./publish.sh --check-destination`. This read-only check uses the
   public GitHub API without credentials. It checks the repository name,
   visibility and reporting setting. A private repository will fail this
   check. A network or rate-limit error leaves the result unverified.
3. Signed out, check that the security policy and matching source are public.
   Signed in as a non-maintainer, open the issue chooser and follow the
   private reporting link. Under **Security > Advisories**, open **Report a
   vulnerability**. Verify that it asks for a synthetic example and impact.
   Close the form without submitting a report.

## Make and check a source archive

Use a clean checkout of the reviewed commit. The following commands use
Bash, Git with `archive --add-file`, curl, GNU sha256sum and JDK 25.

```sh
git status --short
sha256sum -c v1/lib-pins.sha256
tools/build-source.sh HEAD
tree=$(git rev-parse 'HEAD^{tree}')
work=$(mktemp -d)
tar -xzf "dist/axiom-source-$tree.tar.gz" -C "$work"
cd "$work/axiom"
(cd third-party-sources && sha256sum -c ../v1/source-pins.sha256)
./test.sh && ./build.sh
```

The script reads the selected Git tree. It leaves out uncommitted edits,
history and untracked files. It downloads the four matching source archives
from Maven Central and checks their SHA-256 pins before packaging them.
When a library changes, review its license and source contents, update the
binary and source pins together and verify any additional build inputs.
Keep source archives outside the executable classpath.

## Distributing a build

Start with the reviewed source. For a binary release, compare the source
tree with the build revision, include the build scripts and notices, and
keep matching source available at no extra charge beside each download.
The upstream project's current branch cannot substitute for this version.
See [LICENSE](LICENSE), especially sections 4 to 6 and 13.

The desktop JAR and the optional platform installers have different inputs.
The inherited installers add a runtime and may include a browser. Check
their component licenses, source obligations and platform tests separately.
Do not treat a successful JAR build as approval for those packages.

The legacy `publish.sh` workflow creates a remote draft, attaches
`axiom-source.tar.gz` and starts platform builds. Its publish step checks
the presence and digest of the source asset alongside the packages.
Review the draft, archive contents, checksums and source link before
publishing. GitHub's automatic source download omits the extra library
source archives. No GitHub action is needed for local verification.
