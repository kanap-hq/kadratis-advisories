# Kadratis advisories

A public file that says in which version each vulnerability is fixed, with its source. [Kadratis](https://kadratis.com) reads it; anyone can.

Many CVE records name a product without saying which release brings the fix. The vendor often says it, in the notes of the release itself. A robot reads those notes every 6 hours, keeps what is certain, and signs the result.

| File | Content |
|---|---|
| `feed/feed.json.gz` | The feed, compressed |
| `feed/feed.json.gz.sig` | Its Ed25519 signature |
| `feed/withdrawn.json` | What left the feed, when and why |
| `keys/` | The public keys that verify the feed |
| `products.json` | The products read, their repository and their tags |
| [FORMAT.md](FORMAT.md) | Every field, and how to read an entry against an installed version |

## What an entry means

"Grafana's own notes for 13.2.9 say that this release fixes CVE-2026-142621." The entry carries the quote and the address of the page.

**A missing entry says nothing.** The feed covers the products of `products.json` that publish their notes on GitHub, and leaves out everything doubtful. It completes the CVE records and the NVD, and replaces neither.

## Verify the signature

With Node 24 or later, from a copy of this repository:

```sh
node verify.mjs
```

It checks `feed/feed.json.gz` against the two public keys of `keys/`: the current one, and a backup one that takes over if the first is lost. To verify a copy from elsewhere, with the keys you already trust:

```sh
node verify.mjs path/to/feed.json.gz path/to/current.pub.pem path/to/backup.pub.pem
```

The signature file sits next to the feed, with `.sig` at the end. With OpenSSL 3:

```sh
base64 -d feed/feed.json.gz.sig > signature.bin
openssl pkeyutl -verify -pubin -inkey keys/current.pub.pem -rawin -in feed/feed.json.gz -sigfile signature.bin
```

## Report an error

Open an issue with the CVE, the product, and the page that shows the right version. A version listed as fixed by mistake is the most serious error this feed can make: it is handled first.

For a weakness in the signature, the workflow or the robot, use **Report a vulnerability** in the Security tab, so that it stays private until it is fixed.

## How the robot decides

A CVE enters the feed when all of this is true:

1. The notes of a stable release name it, in full, in a passage that speaks of a fix or of security.
2. Nothing in the notes leaves a doubt: a partial fix, a fix undone or completed later, a workaround, a test, a line of documentation, a link to another CVE, two releases of one branch that announce the same fix.
3. CVE.org publishes the record, and the record names the product. The CVE of a library that the product ships belongs to that library.
4. The record does not contradict the notes. Where both give versions and they differ, the entry stays out.

A newer branch in doubt does not keep the entry out: the entry says from which branch it no longer knows (see below).

Then, before publication: every version exists at the vendor, the quote is in the notes word for word, new addresses answer, the volume has not jumped, and nothing has left without a written reason. One failure stops the pass, and the previous file stays in place.

### Newer branches

A reader takes a branch newer than the last fixed version as not concerned. That holds when the branch was cut after the fix. When a newer branch, silent about the CVE, was already open at the time of the fix, or opened in the 30 days that followed, the entry carries `uncertain_from`: from that branch on, a reader answers "to confirm". The field goes away when the vendor's notes or the CVE record settle the branch.

Both limits come from the full release history of the products read, compared with the versions given by the NVD and CVE.org. Of the newer branches already open at the time of a fix, 42 out of 94 were affected. Of those opened within 90 days after it, 1 out of 276 was.

## Run it

There is nothing to install.

```sh
node --test                                             # the tests, without network
GITHUB_TOKEN="$(gh auth token)" node build.mjs out      # reads the notes, writes out/ unsigned
node check-freshness.mjs                                # exit code 1 when the published feed is over 24 hours old
```

`out/set-aside.json` lists every CVE left out, with its reason.

To add a product, describe it in `products.json`: its key in the Kadratis catalog, its repository, the pattern of its stable tags, its branches, and the names CVE records give it. The versions behind those names must be the numbers of the repository; a rebuild with its own numbers goes under `other_numbering`.

## When a pass fails

- **Unusual volume.** Read the counts in the log. If the change is real, run the *Feed* workflow by hand with *accept_volume*.
- **A repository changed its name.** Check that it is the same project, then update `products.json`.
- **A wrong signature on the feed in place.** Someone changed the file outside the workflow. Restore the last commit of the robot.

The signing key lives in the `publish` environment, and one step of one job reads it. To move to the backup key, replace the secret `FEED_SIGNING_KEY`: readers already accept it. Then publish a new backup key in `keys/`, and in the readers.
