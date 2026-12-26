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

1. The notes of a stable release name it, in full, and say close by that it is fixed: a word of repair, a "Security" list, or the announcement of a security release. The words "security" or "vulnerability" in a sentence are not enough.
2. Nothing leaves a doubt, in the passage or in what leads to it (every title above, the introducing sentence, the items it sits under): a CVE not fixed yet, a known issue, a call to upgrade to another version, a partial fix, a fix undone or completed later, a workaround, a test, a line of documentation, a link to another CVE, two releases of one branch that announce the same fix.
3. No higher version of the same branch was cut before the fix, and no higher release line of that branch opened in the 30 days that followed, unless the CVE record settles it: 2.19.0, ten days after a fix in 2.18.3, may lack it.
4. CVE.org publishes the record, and the record names the product. The CVE of a library that the product ships belongs to that library.
5. The record does not contradict the notes. Where both give versions and they differ, the entry stays out.

A newer branch in doubt does not keep the entry out: the entry says from which branch it no longer knows (see below).

Then, before publication: every version exists at the vendor, the quote is in the notes word for word, new addresses answer, the volume has not jumped, no product has lost most of its entries, and nothing has left without a written reason, not even a doubt. GitHub must hand over as many releases as it counts, and CVE.org every record it had. One failure stops the pass, and the previous file stays in place.

### Newer branches

A reader takes a branch newer than the last fixed version as not concerned. That holds when the branch was cut after the fix. When a newer branch, silent about the CVE, was already open at the time of the fix, or opened in the 30 days that followed, the entry carries `uncertain_from`: from that branch on, a reader answers "to confirm". However late the branch opened, a CVE record that holds it affected, with no fix known, keeps the doubt. The dates are those of the tags: a pre-release, or a version without a release page, counts. The field goes away when the vendor's notes settle the branch, or when the CVE record does: it bounds the versions, leaves none open, and was updated after the first stable release of the branch.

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

## First run

Run the *Feed* workflow by hand with *accept_volume*. Without a feed in place, a scheduled pass fails: a feed that was lost must not pass for a first run.

## When a pass fails

- **Unusual volume, or most entries of a product left.** Read the counts in the log, printed before the failure. If the change is real, run the *Feed* workflow by hand with *accept_volume*.
- **Notes that gave an entry are now empty.** Look at the page. If the vendor emptied it, run the workflow by hand with *accept_volume*.
- **A repository changed its name.** Check that it is the same project, then update `products.json`.
- **A wrong signature on the feed in place, or a missing feed.** Someone changed the files outside the workflow. Restore the last commit of the robot.
- **Fewer releases than GitHub counts, a tag without a date, a record CVE.org no longer finds.** A source is failing. The next pass tries again; look into it when it lasts more than a day.

## The signing key

It lives in the `publish` environment, and one step of one job reads it.

**It is lost.** Replace the secret `FEED_SIGNING_KEY` with the backup key: readers already accept it. Then publish a new backup key in `keys/`, and in the readers.

**It is stolen.** Whoever holds it can sign a false feed, and readers accept both keys until they are updated. The signature then protects nobody by itself: a false feed still has to reach a reader, through this repository or a mirror.

1. Check that the last commits of `feed/` come from the workflow. Restore the last good one.
2. Replace the secret with the backup key, run the *Feed* workflow once by hand, and check that it succeeds. The feed in place is now signed by the backup key. The order matters: the robot verifies the feed in place before it writes a new one, and stops if the key that signed it is gone from `keys/`.
3. Only then, remove the stolen public key: in `keys/`, the backup public key becomes `current.pub.pem`, and the public half of a new key becomes `backup.pub.pem`. Both files must be there.
4. Release a version of each reader without the stolen key, with a new backup key. Until an installation updates, it still accepts what the stolen key signs.
5. Say so publicly: a security advisory on this repository, with the date from which the key was exposed, and the version of the readers that no longer accepts it.
6. Find how it left, and renew every other secret kept in the same place.

## License

- **The robot** (every file but the ones below): [AGPL v3](LICENSE), like Kadratis.
- **The data** (`feed/`, `example/` and `products.json`): [CC BY-SA 4.0](LICENSE-DATA). Copy, use and republish them, also commercially. Name "Kadratis advisories" with a link to this repository, say what you changed, and share a modified version under the same license.

These conditions apply when you share the data: using it inside your company asks for nothing. The passages quoted from release notes belong to their publishers.
