# Feed format

This page describes format 1 of the Kadratis advisories feed: where the files are, how to check the signature, what each field means, and how to read an entry against an installed version. It is written for whoever codes a reader.

## Files

| File | Content |
|---|---|
| `feed/feed.json.gz` | The feed: one JSON document in UTF-8, compressed with gzip |
| `feed/feed.json.gz.sig` | Its detached Ed25519 signature |

Both are served from the `main` branch:

```
https://raw.githubusercontent.com/kanap-hq/kadratis-advisories/main/feed/feed.json.gz
https://raw.githubusercontent.com/kanap-hq/kadratis-advisories/main/feed/feed.json.gz.sig
```

A mirror serves the same two files, byte for byte, under the same names. The signature makes the origin of the copy irrelevant.

The robot writes the pair in one commit, every 6 hours. The host caches each file separately for a few minutes, so a reader can meet a new file with the previous signature. Treat it as any wrong signature (keep the data already held), and try again later.

## Signature

- Ed25519 (RFC 8032, no prehash) over the exact bytes of `feed.json.gz`. Check it before decompressing.
- `feed.json.gz.sig` holds the 64 bytes of the signature in base64, followed by a newline.
- Two public keys are accepted: the current one and the backup one. One valid signature is enough. The reader ships with both, so a lost key does not force every installation to update.

In Node:

```js
crypto.verify(null, feedBytes, publicKey, Buffer.from(signatureText.trim(), 'base64'))
```

## Document

```json
{
  "format": 1,
  "generated_at": "2026-12-26T10:00:00Z",
  "fixes": [
    {
      "cve": "CVE-2026-142621",
      "product": "grafana",
      "fixed": ["12.4.18", "13.0.16", "13.1.13", "13.2.9", "13.3.4", "13.4.1"],
      "status": "confirmed",
      "method": "release_notes",
      "added_at": "2026-12-26T10:00:00Z",
      "source_url": "https://github.com/grafana/grafana/releases/tag/v13.2.9",
      "quote": "- Security: Fix CVE-2026-142621"
    }
  ],
  "recognition": []
}
```

| Field | Meaning |
|---|---|
| `format` | Integer. This page describes `1` |
| `generated_at` | When the robot started the pass that wrote the file, UTC, to the second. It moves at every pass, even when no entry changed |
| `fixes` | One entry per pair of `cve` and `product`, sorted by product, then by CVE |
| `recognition` | Reserved for the rules that recognise software names. Always `[]` today; ignore its content |

An entry of `fixes`:

| Field | Type | Meaning |
|---|---|---|
| `cve` | `CVE-YYYY-NNNN…`, upper case | The vulnerability |
| `product` | text, `^[a-z0-9][a-z0-9-]*$` | The product's key in the Kadratis catalog. `products.json` lists the ones the robot reads |
| `fixed` | array of 1 to 50 [versions](#versions), none written twice | The first fixed release of each branch. A branch can have several, when each of its release lines has its own fix: the later one counts. Ascending when all of them are digits and dots |
| `uncertain_from` | branch key, written as a [version](#versions), optional | From this branch on, the robot cannot tell whether the fix is there. See line 5 of the verdicts |
| `status` | text, `^[a-z_]{1,40}$` | `confirmed`, or `to_confirm` for an entry that is not certain. The robot writes `confirmed` only: what it doubts stays out. Accept any other value, and read it as `to_confirm` |
| `method` | text, `^[a-z_]{1,40}$` | How the entry was found. Today: `release_notes`, for release notes and changelogs, or `security_advisory`, for the advisories of Red Hat. `ai_reading` marks what a [language model](README.md#the-reading-by-a-language-model) read, on the advisories of Cisco first: the code checks each of its answers against the vendor's page. It is off today, and no entry has it |
| `added_at` | UTC, to the second | When the pair of CVE and product first entered the feed. It does not move when `fixed` grows, nor when a withdrawn entry comes back |
| `source_url` | `https://` address | The vendor's page the quote comes from: a release on GitHub, a section of a changelog there, or an advisory of Red Hat or of Cisco |
| `quote` | text, 500 characters at most | The passage that names the CVE, copied as written, on one line. It can be several passages of the same page, joined by ` […] `: those that name the CVE, the product and the versions. These words belong to the vendor: the license of the data [does not cover them](README.md#license) |

`uncertain_from` is a newer branch (`13.5`, `25`) than the last version of `fixed`, when all of them are digits and dots. The branch may not be open yet: `4.23`, for a source that says nothing of the minor releases to come. It is absent when no branch is in doubt; `null` or an empty text is malformed. It has been part of format 1 from its first file, so **a reader must honour it**: ignoring it would clear a branch that may lack the fix.

`quote` comes from outside. It can hold Markdown or HTML markup. Show it as plain text, escaped, and never interpret it.

### Versions

A version, in `fixed` or in `uncertain_from`, has one of two forms:

| Form | Pattern | Examples |
|---|---|---|
| Digits and dots | `^\d{1,9}(\.\d{1,9}){0,5}$` | `13.2.9`, `25` |
| The vendor's own numbering | `^(?=.*\d)(?=.*[^\d.])[A-Za-z0-9](?:[A-Za-z0-9 ._()+-]{0,38}[A-Za-z0-9)])?$` | `15SU5`, `X15.5.20`, `3.3 Patch 12`, `9.4(5a)` |

Any other text, `1..2` or seven numbers for instance, breaks the format.

**A version in the vendor's own numbering is shown as written, and compared [by its last number](#versions-without-a-readable-branch) alone.** As soon as an entry holds one, in `fixed` or in `uncertain_from`, none of its versions is read by branch. Test this before any comparison: `15SU5` read as a number can clear every version of the product. Such an entry has no order either, so `fixed` and `uncertain_from` can come in any.

The robot writes the second form for the products of `products.json` that have `advisories`, and for no other. Elsewhere, it removes tag prefixes such as `v`, `release-` or `docker-v` first, and refuses to sign an entry that kept one: `v13.2.9` would be a valid version of the second form, and would lose its verdict. Pre-releases are never listed.

## What a reader does with the file

1. Refuse a download over 10 MB, or over 100 MB once decompressed.
2. Verify the signature. Wrong or missing: refuse the file.
3. Refuse a `format` other than `1`.
4. Refuse a `generated_at` older than the one of the file already held. A mirror could otherwise bring back an old file, whose signature is still valid.
5. Refuse a file with an entry that breaks the tables above, `uncertain_from` included.

**Refusing means keeping the previous data as it is, and saying so.** A refused file never empties anything.

Three things are not errors:

- a `product` the reader does not know: skip the entry;
- a field this page does not name: ignore it. Fields can be added without changing `format`;
- an unknown `method` or `status`: keep the entry. An unknown `status` reads as `to_confirm`.

A file whose `generated_at` is over 24 hours old is stale: the robot has stopped, or the mirror has. Its content stays valid. Show its age.

## Reading an entry

The question is always the same: given the `fixed` list of an entry, is this installed version concerned?

### Installed version

- Spaces around the version are removed, then an optional `v` or `V` in front: `v13.2.9` is `13.2.9`.
- Then come one to six numbers, separated by dots, of nine digits at most. The rest is the suffix: `-rc.1`, `+security-01`, `-1ubuntu2`.
- Anything else is unreadable, and gives `to_confirm`: no number at the start (`latest`), more than six numbers, a longer number, an epoch (`2:1.30.0-1`). Never keep the first six numbers of a longer list.

### Branches

The reader knows the branch of the installed version: it is the version key of its own catalog (`13.2` for Grafana 13.2.1, `24` for Node.js 24.3.0). The feed does not repeat it.

- A fixed version belongs to the branch whose key is its own beginning, number by number. `13.2.9` belongs to `13.2`, and to neither `13` nor `13.20`.
- The installed version must belong to the branch by the same rule. If it does not (`2024-05-01` in `13.2`, `13.2.1` in `13.5`), one of the two was read wrongly: the verdict is `to_confirm`.
- Versions compare number by number, never as text. A missing number is 0: `13.2` equals `13.2.0`, and `13.10.0` is later than `13.9.0`.
- A branch is newer than a fixed version when its key is greater than the same count of leading numbers of that version. `13.4` is newer than `13.2.9`; `25` is newer than `24.24.0`.

### Verdicts

Two readings exist. The table below reads by branch. It needs an entry made of digits and dots only, and a reader that has the branch of the installed version, written with digits and dots. Without one or the other, [the last number](#versions-without-a-readable-branch) decides.

Apply the first line that matches.

| # | Case | Verdict |
|---|---|---|
| 1 | The entry is not `confirmed`, the installed version is unreadable, or it does not belong to the branch | `to_confirm` |
| 2 | The branch holds a fixed version, and the installed version is lower | `affected` |
| 3 | The branch holds a fixed version, and the numbers are equal, but the installed version carries a pre-release suffix (`13.2.9-rc.1`) | `to_confirm` |
| 4 | The branch holds a fixed version, and the installed version is equal or later | `fixed` |
| 5 | The branch holds no fixed version, and is `uncertain_from` or newer | `to_confirm` |
| 6 | The branch is newer than the last fixed version of the list, and its first release came out before the day of `generated_at` | `not_concerned`, unless another source keeps the version |
| 7 | Any other branch: older than the list, between two listed branches, or newer with a first release that is too recent or has no known date | `to_confirm` |

Notes:

- For line 5, compare the branch with as many leading numbers of `uncertain_from` as its key has. `13.5`, `13.10` and `14` are all reached by `13.5`, and so is `13` for a reader whose branches are shorter.
- For line 6, compare days in UTC: a branch first released on 25 December is covered by a feed written on 26 December at any hour, and one released on the 26th is not yet. The robot had not seen a branch that came out later, so it could not say `uncertain_from`. The next feed settles it.
- The release date of a branch is a day (`2026-12-25`), or an instant with `Z` or an offset, converted to UTC first: `2026-12-26T01:00:00+02:00` is 25 December. Anything else, an incomplete date (`2026-12`) or an instant without an offset included, is an unknown date.
- **A reader that does not know when the branch was first released never answers `not_concerned`**: line 7 applies. Lines 1 to 5 need no date.
- If two fixed versions fall in one branch of the reader, the later one counts.
- An installed version known by its branch only (`13.2`) reads as its first release, `13.2.0`. It is then `affected` when the fix came in a later release of that branch.
- For line 3, any text after the numbers other than build metadata introduced by `+` counts as a pre-release suffix.
- The feed adds and clarifies. It never removes a vulnerability that another source keeps on a version: when they disagree, the row stays, marked "to confirm".

### Versions without a readable branch

When a version of `fixed` or `uncertain_from` is in the vendor's own numbering (`15SU5`, `3.3 Patch 12`), or when the reader's catalog gives no branch in dotted numbers for the installed version, the table above does not apply. The last number decides.

- Two versions compare only if they have the same form: the same text once every run of digits is replaced by `#`, ignoring case and repeated spaces.
- Both hold at least two numbers, or three when a dot comes just before the last one, since `7.4` and `7.6` may be two branches. None is longer than nine digits, and all their numbers are equal except the last one.
- The installed version is then `affected` when its last number is lower than that of the fixed version, and `fixed` when it is equal or higher. If several fixed versions compare, the highest counts.
- Dotted fixed versions are compared this way only when the branch is missing or unreadable. Build metadata introduced by `+` in the installed version is then ignored; any other suffix changes the form.
- If the installed version compares in the same way with `uncertain_from` and is equal or higher, the verdict is `to_confirm`.
- Anything else is `to_confirm`, as is an entry that is not `confirmed`. This rule never gives `not_concerned`.

Examples: `15SU4` / `15SU5` affected; `15SU6` / `15SU5` fixed; `14SU3` / `14SU6`, `15SU5` affected, fixed in `14SU6`; `7.4.2` / `7.4.3` affected; `7.6` / `7.4`, `7.4.2.1` / `7.4.3`, `7.4.3-rc.1` / `7.4.3`, `15SU3a` / `15SU5`, `3.3` / `3.3 Patch 12`, `21c` / `19c` to confirm.

`example/last-number.json` holds these cases, and others.

### Example

The Grafana entry above, read in full. `example/verdicts.json` holds these cases, and others, for the reader's tests. There, `branch_released` is the day the branch was first released; when it is absent, the reader does not know it.

| Branch | Installed | Verdict |
|---|---|---|
| `13.2` | `13.2.1` | `affected` |
| `13.2` | `13.2.9` | `fixed` |
| `13.2` | `13.2.10` | `fixed` |
| `13.2` | `13.2.9-rc.1` | `to_confirm` |
| `13.2` | `13.2` | `affected` |
| `13.5`, released on 20 November | `13.5.0` | `not_concerned` |
| `13.5`, released on 26 December, or on an unknown date | `13.5.0` | `to_confirm` |
| `13.5` | `13.2.1` | `to_confirm` |
| `12.3` | `12.3.6` | `to_confirm` |

The same entry with `"uncertain_from": "13.5"`: `13.5.0` reads `to_confirm`, as does every later branch. Nothing changes for the branches up to `13.4`.

## What the feed guarantees

- A version listed in `fixed` exists as a stable release at the vendor, and the vendor's own page for that release (its notes, its section of the changelog, its advisory) names the CVE. For an advisory read by a language model, no list of releases is at hand: the version is on the page, and no version that the vendor holds as affected reads `fixed` or `not_concerned` against the entry.
- The CVE record names the product, and does not contradict the entry.
- Except for these advisories, no higher version of the same branch came out before a version listed in `fixed`, nor in a higher release line opened in the 30 days that followed, unless the CVE record settles it. This is what makes line 4 safe.
- At each pass, every newer branch that may have been cut before the fix is covered by `uncertain_from`. This is what makes line 6 safe. A source that cannot be read stops nothing: its entries stay, and `uncertain_from` then covers every branch opened since. The field leaves the entry once the vendor's notes settle the branch, or a CVE record that bounds the versions, leaves none open, and was updated after the branch came out.
- In doubt, there is no entry. **A missing entry says nothing about a CVE.**

An entry can grow (a branch gets its fix later), gain or lose `uncertain_from`, or be withdrawn. Every withdrawal, and every `uncertain_from` that goes away, has its reason in `feed/withdrawn.json`, which is there for people: it is not signed, and a reader does not need it.

## Stability

The same entry is the same bytes from one pass to the next: one entry per line, fields in the order of the table, no spaces, a newline at the end. Two files can be compared line by line once decompressed.

## Example files

`example/` holds a small signed feed, for tests:

| File | Content |
|---|---|
| `example/feed.json.gz`, `example/feed.json.gz.sig` | The feed and its signature |
| `example/test-key.pub.pem` | The public key that verifies it |
| `example/verdicts.json` | Installed versions and the verdict each one must get |
| `example/last-number.json` | The same for the reading by the last number, each case with its own `fixed` |

The example is signed with a throwaway key whose private half was destroyed. That key signs nothing else, and a reader must never accept it in production.

## License

The data are under [CC BY-SA 4.0](LICENSE-DATA), except `quote`, whose words belong to the vendors: see [License](README.md#license).
