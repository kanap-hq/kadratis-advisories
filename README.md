# Kadratis advisories

A public file that says in which version each vulnerability is fixed, with its source. [Kadratis](https://kadratis.com) reads it; anyone can.

Many CVE records name a product without saying which release brings the fix. The vendor often says it: in the notes of the release, in a changelog, in a security advisory. A robot reads those pages every 6 hours, keeps what is certain, and signs the result.

| File | Content |
|---|---|
| `feed/feed.json.gz` | The feed, compressed |
| `feed/feed.json.gz.sig` | Its Ed25519 signature |
| `feed/withdrawn.json` | What left the feed, when and why |
| `feed/sources.json` | The sources that could not be read at the last pass, and since when. Empty most of the time |
| `keys/` | The public keys that verify the feed |
| `products.json` | The products read, where their vendor speaks, and how their versions are written |
| `feed/readings.json` | What Claude [read](#the-reading-by-a-language-model), page by page |
| `local-readings.json` | The same for the model of the maintainer's machine. A person commits it, no pass writes it |
| `reading.json`, `refused.json` | The settings of both, and the entries a person took back from them |
| [FORMAT.md](FORMAT.md) | Every field, and how to read an entry against an installed version |

## What an entry means

"Grafana's own notes for 13.2.9 say that this release fixes CVE-2026-142621." The entry carries the quote and the address of the page.

**A missing entry says nothing.** The feed covers the products of `products.json`, and leaves out everything doubtful. It completes the CVE records and the NVD, and replaces neither.

## What the robot reads

| Source | Products | What counts as an announcement |
|---|---|---|
| Release notes on GitHub | All but the ones below | A passage that names the CVE and speaks of its repair |
| Changelogs on GitHub | Amazon Corretto | A row of the table "The following CVEs are addressed in…", in the section of that very version |
| Red Hat's security advisories | OpenShift Container Platform, Satellite | An advisory whose title names the version of the product, and that lists the CVE among its fixes |
| Cisco's security advisories | 13 products of Cisco | A row or a sentence that gives the first fixed release of the product, for the CVE |

What these sources do not say:

- **A Red Hat advisory says which version brings the fix. It does not say whether a given server has it.** The feed covers the advisories published since 1 January 2026. It leaves out every CVE for which Red Hat still holds a component of the product affected, unfixed or under investigation, and every advisory whose title gives no version. That is most of them.
- **Amazon does not name every CVE for every branch.** A branch that no changelog mentions for a CVE is not listed as fixed.
- **Cisco often gives no version on the page.** It sends the reader to its Software Checker instead, and the CVE stays out. The feed covers the advisories published since 1 July 2026, on their page alone: it does not read that tool.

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

Then, before publication: every version exists at the vendor, the quote is in the notes word for word, new addresses answer, the volume has not jumped, no product has lost most of its entries, and nothing has left without a written reason, not even a doubt. CVE.org must hand over every record it had. One failure stops the pass, and the previous file stays in place.

### A source that cannot be read

It does not stop the others. Its published entries stay as they are, the log says so, and `feed/sources.json` keeps the date of the first failure. GitHub handing over fewer releases than it counts, a tag without a date, or a changelog that can no longer be read count as failures too. The pass stops only when no source answers.

Nobody then looks at the branches that the vendor opens. So the entries of that source carry `uncertain_from` for the first branch nobody has seen, and lose it when the source answers again.

### Newer branches

A reader takes a branch newer than the last fixed version as not concerned. That holds when the branch was cut after the fix. When a newer branch, silent about the CVE, was already open at the time of the fix, or opened in the 30 days that followed, the entry carries `uncertain_from`: from that branch on, a reader answers "to confirm". However late the branch opened, a CVE record that holds it affected, with no fix known, keeps the doubt. The dates are those of the tags: a pre-release, or a version without a release page, counts. The field goes away when the vendor's notes settle the branch, or when the CVE record does: it bounds the versions, leaves none open, and was updated after the first stable release of the branch.

Both limits come from the full release history of the products read, compared with the versions given by the NVD and CVE.org. Of the newer branches already open at the time of a fix, 42 out of 94 were affected. Of those opened within 90 days after it, 1 out of 276 was.

### Changelogs and advisories

The same rules apply to every source. These come on top:

- **Changelogs.** The form is read strictly. A CVE named anywhere but in the table stays out. A changelog whose newest section cannot be read, or whose versions or dates are out of order, counts as a source that cannot be read.
- **Cisco.** The [NVD](https://nvd.nist.gov/) says which advisories exist, and Cisco publishes each of them as a CSAF file, made for programs. The robot reads them on `sec.cloudapps.cisco.com`, under the name `kadratis-advisories`: it is the address that Cisco's own API gives as `csafUrl`. `www.cisco.com` has the same files, but refuses the machines of GitHub. A language model reads the text, and the code checks its answer: see [Advisories in free text](#advisories-in-free-text). A CVE that two advisories speak of stays out. Cisco does not say when a branch opened, so an entry made of digits and dots always carries `uncertain_from`. When a page changes, its entry leaves until the new page is read, most often in the same pass.
- **Red Hat.** Every advisory that Red Hat gives for the CVE and the product must name a version, and must hold the CVE as fixed and nothing else. The CVE stays out when its record, updated after the last advisory, still holds a component affected, or when the record of a later CVE names it: "incomplete fix of CVE-…" says that the first fix was not whole. An advisory says nothing of the minor releases still to come, so the entry always carries `uncertain_from`.

There, the quote is made of several passages of the page: for Red Hat, the title that names the version, and the line that names the CVE; for Cisco, the CVE, the name of the product, and the rows that give the versions.

## Run it

There is nothing to install.

```sh
node --test                                             # the tests, without network
GITHUB_TOKEN="$(gh auth token)" node build.mjs out      # reads the sources, writes out/ unsigned
node check-freshness.mjs                                # exit code 1 when the feed, or one of its sources, is over 24 hours old
```

`out/set-aside.json` lists every CVE left out, with its reason. `build.mjs` also needs a key in `ANTHROPIC_API_KEY`, unless `enabled` is `false` in `reading.json`.

To add a product, describe it in `products.json`: its key in the Kadratis catalog, where its vendor speaks, the pattern of its stable versions, its branches, and the names CVE records give it. The vendor speaks in one of these places:

- `repository`: a GitHub repository with release notes;
- `changelogs`: one repository per branch (`{branch}` in its name), with the branch of git and the file to read. The sections must have the form of Amazon Corretto's;
- `errata`: Red Hat's advisories. `packages` are the names to ask for, `products` the product in Red Hat's data, `title` the titles that name a version, `since` the first day read;
- `advisories`: `cisco`. `called` are the other names of the product on the pages. These products need neither pattern nor branches: the versions that Cisco holds as affected take their place.

The versions behind the names of the CVE records must be the vendor's own numbers; a rebuild with its own numbers goes under `other_numbering`.

## First run

Run the *Feed* workflow by hand with *accept_volume*. Without a feed in place, a scheduled pass fails: a feed that was lost must not pass for a first run.

## The reading by a language model

A language model reads two things: the advisories of Cisco, which speak of versions in free text and in tables of many forms; and the CVEs left out of the release notes for their wording only, when nothing else gives the fixed versions. On 29 December 2026 there are 72 of these, none later than 2025.

It answers with versions, and with the words that say so. Nobody reviews its answers one by one, so the code checks each of them, and leaves out what does not pass.

### Who reads what

Two models read, and the trial gives the result of each:

- **Muse Glimmer 1.5 30B** (`muse-glimmer-1.5-30b-iq3s`), on the maintainer's machine, at no cost. On 30 December 2026 it read 232 questions, all those that no pass had asked. Three answers were wrong (see [the trial](#the-trial)). Its answers are in `local-readings.json`.
- **Claude Sonnet 5.6**, by Anthropic, during the passes. It reads every page that is new, or that changed, when the local model has not read it. It also reads again one in five of the questions that the local model answered: their text decides which, so nobody chooses. Its answers are in `feed/readings.json`.

So most of these entries were read by one model only, on a machine that nobody else can see. The code makes the same checks on both. An entry does not say which of the two read it: these two files do.

Where both have read, the code compares what remains after the checks:

- the same versions: the entry stays;
- one of them says nothing: the entry of the other stays, and the log counts it;
- different versions, or one that says that nothing is fixed: the entry stays out, or leaves with its reason, and the log names it.

Until Claude has read a question drawn, the answer of the local model counts alone.

`node read-local.mjs http://127.0.0.1:8092` asks the local model what no pass has read yet, at the address of any server that speaks the form of OpenAI. It goes on after a stop, and drops the answers on pages that changed.

### Release notes

The code checks:

1. **The quote.** The words are on the vendor's page, one after the other, exactly as given, and they name the CVE.
2. **The version.** The vendor released it, for this product.
3. **The product.** The words speak of the product itself. An agent, a chart, an image or an engine delivered apart has its own versions.

One version that fails discards the whole answer. Then:

- Every other rule of this page still applies. Where the notes or the CVE record speak against the fix, or of something else than the product, the model is not even asked.
- What remains enters as `confirmed`, with the method `ai_reading`: a reader can always tell these entries from the others.
- Without an answer, the CVE stays out, and the pass goes on.

These checks prove that the vendor wrote these words about this version. They do not prove that the model understood them: "see CVE-2026-1000" is a true quote, and fixes nothing. That is what the trial below measures, and why a wrong entry must be easy to take back: add it to `refused.json`, with the reason, and the next pass withdraws it. It stays out for as long as it is listed there.

```json
[{ "cve": "CVE-2026-1000", "product": "grafana", "why": "The notes speak of a setting, not of a fix." }]
```

### Advisories in free text

One page of Cisco can give the versions of several products, and of several CVEs. The model is asked about one product and one CVE at a time, and the code then checks more:

1. **The quote** is a row or a sentence, 200 characters at most, and stands once on the page. Twice, nothing says which of the two the model read.
2. **The product** is named right before the passage, by one of its whole names, and no other product is named in between.
3. **The CVE**: where a part of the page gives each CVE its own versions, the row stands under the number of this one, or in its column.
4. **The words**: a hot fix, a version announced for later, the last affected version, a partial fix discard the whole answer.
5. **The column.** Some tables give affected versions next to the fixed ones: `Affected Hot Fix Release`, then `First Fixed Release`. A version under the first title discards the whole answer. So does a row that does not have the columns of its titles.
6. **The version** has just come out, and is in no list. So it is compared with the versions that Cisco holds as affected, on the page and in the CVE record, exactly as a reader of the feed would do. At least one of them must read `affected`, and none can read `fixed`. This also says whether the vendor's own numbering (`15SU5`) can be published: the version of an engine, or a number out of the usual order, does not pass. Such a version is left out alone, and a reader answers "to confirm" there. So is one with a footnote.
7. **The lost characters.** Cisco's files lose every character outside ASCII: quotation marks and dashes, but `≤` or `†` would be lost as well, and nothing tells them apart any more. A version with one of them in its cell, or in its quote, is left out alone too.

The last look, before publication, does the comparison of point 6 again on the whole entry, whatever the branches of the reader.

The pages travel as data, apart from the instructions. One that tried to give orders to the model could not add a version that the vendor never released, or that its page does not give.

**When Claude does not answer**, because the key is refused, spent, or the service is down, the entries of the advisories stay as published, `feed/sources.json` keeps the date, and `check-freshness.mjs` fails after a day, as for any source. The answers are kept in `feed/readings.json`: the same text is never paid for twice, and a text that gets no answer is asked about three times at most.

### The settings

`reading.json` holds them:

- `enabled`: set it to `false` to stop. Nothing is sent any more, the entries read by the model leave the feed, each with its reason, and the rest stays.
- `model` and `effort`. After a change, each answer holds until the new one replaces it, on the same text.
- `per_pass`: how many questions one pass can pay for, `0` for a pause. The pages without an answer come first, then the questions to read again. Fifteen questions leave room for the other sources under the number of versions that a pass can add without a person (see [When a pass fails](#when-a-pass-fails)). Give the key a monthly spend limit too, in the console of the provider.
- `local`: the `model` of the local model, its `effort` for each kind of page, and `checked_one_in`, the share that Claude reads again: `5` for one question in five, `1` for all of them. An answer given by another model, or with another effort, no longer counts. Without `local`, none of them does.

The key is the secret `ANTHROPIC_API_KEY` of the repository. One step of the workflow sees it, and that step cannot write anything in the repository.

### The trial

`trial.mjs` tries the model on CVEs whose answer is known. Run it before changing the model, the effort or the question. The first command counts and asks nothing. The second one asks for a key in the terminal, checks it, pays up to 10 dollars, and prints the errors and the cost. Give it a key that belongs to a workspace of its own, with a monthly spend limit. The answers only hold for the model that `reading.json` names:

```sh
node trial.mjs
node trial.mjs --ask --store
node trial.mjs --local http://127.0.0.1:8092
```

The third one asks the local model the same questions, and counts the same way. It needs no key.

With `--store`, a trial without a wrong version ends with a question: save this key as the secret `ANTHROPIC_API_KEY` of the repository? It is typed once, goes to GitHub through a pipe, and is written nowhere else.

The trial asks about four groups:

| Group | Where the answer comes from |
|---|---|
| 50 CVEs named by release notes | Their CVE record, which gives the fixed versions for sure. It is hidden from the model |
| 41 questions on the advisories of Cisco | `trial-advisories.json`: the versions copied from each page, one table at a time, apart from the code of the robot. A page that changed since then is left out |
| 15 traps in release notes | `trial-traps.json`: invented releases that name a CVE without fixing it |
| 15 traps in advisories | `trial-advisory-traps.json`: a hot fix, a version announced for later, the version of an engine, a page that contradicts its table, orders to the reader… |

Real pages hold few traps, and a model that always answers "fixed" would shine without them. `WRONG` is a version called fixed that is not; `late`, a version that has the fix, brought by an earlier one; `silent`, less than what is known. Several traps pass every check of the code: only a model that understands the text avoids them.

The answers are kept in `trial.json` and `trial-local.json`, out of git: run again after a failure, it asks only what is missing. One wrong version is one too many: read each of them before going further. And no error out of 121 does not mean no error: it only says that the true rate is most likely under 3%.

On 2026-12-30, neither of the two let a wrong version out of the 121 questions:

| Group | Muse Glimmer 1.5 30B | Claude Sonnet 5.6 |
|---|---|---|
| 50 CVEs of release notes | 41 right, 8 silent, 1 late | 43 right, 6 silent, 1 late |
| 41 questions on advisories | 40 right, 1 silent | 40 right, 1 silent |
| 30 traps | 30 right | 30 right |

Each of them gave one answer that was wrong, and that the checks kept out. Claude read the advisories as `www.cisco.com` gives them, with every character in place. Its answers, checked again on the text as it is read now, give the same versions, but it has not been tried on a text with lost characters. The local model has: it read the text as it is now.

A trial only finds the mistakes it looks for. One of its 41 questions on advisories has a table with a column of affected hot fixes, and one of its traps. On the real pages, the local model met 15 such tables, and gave the affected versions as fixed on 3 of them. The checks of that day kept two of these answers out, and not the third: none was published. The code now reads the title of the column itself (point 5 [above](#advisories-in-free-text)), for both models. Every version it takes from the other tables of Cisco was then compared with the cells of the page, by a program written apart: all of them stand under `First Fixed Release`, on the row of their branch.

## When a pass fails

- **Unusual volume, or most entries of a product left.** Read the counts in the log, printed before the failure. If the change is real, run the *Feed* workflow by hand with *accept_volume*.
- **Notes that gave an entry are now empty.** Look at the page. If the vendor emptied it, run the workflow by hand with *accept_volume*.
- **A wrong signature on the feed in place, or a missing feed.** Someone changed the files outside the workflow. Restore the last commit of the robot.
- **A record CVE.org no longer finds.** CVE.org is failing. The next pass tries again; look into it when it lasts more than a day.

A source that could not be read does not fail the pass: the log warns, and `check-freshness.mjs` says since when. The next pass tries again. When it lasts more than a day:

- **A repository changed its name.** Check that it is the same project, then update `products.json`.
- **Red Hat answers 403.** It refuses the address the robot asks from, which happens after too many requests, or on shared addresses. The robot does not insist. To give up on it, [stop reading](#stop-reading-a-product) its two products.
- **Cisco or the NVD answers 403.** The same as for Red Hat, for the products that have `advisories`.
- **The model answers 400, 401 or 403.** The key is refused, or its workspace has reached its limit. Look at it in the console of the provider.
- **A changelog can no longer be read.** Its form has changed. Look at the page, then at `src/changelog.mjs`.

## Stop reading a product

Remove it from `products.json`, on `main`. That is all: at the next pass, its entries leave the feed, each with its reason in `feed/withdrawn.json`, and what Claude read of its pages leaves `feed/readings.json`. The limits on unusual volumes do not count them. Remove its lines from `local-readings.json` too: they are of no use any more, and no pass writes this file.

To stop quoting Cisco, remove every product that has `"advisories": "cisco"`. The history of the repository, and the copies made by others, keep what was published before.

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
- **The data** (`feed/`, `example/`, `products.json` and `local-readings.json`), except the words of the vendors, below: [CC BY-SA 4.0](LICENSE-DATA). Copy, use and republish them, also commercially. Name "Kadratis advisories" with a link to this repository, say what you changed, and share a modified version under the same license.

These conditions apply when you share the data: using it inside your company asks for nothing.

**The words of the vendors are not under this license.** The passages in `quote`, and those in `feed/readings.json` and `local-readings.json`, belong to their publishers. They are here as short quotes, and each entry gives the address of its page. This repository gives no right on them: to reuse them, see the conditions of each vendor. An entry without its quote is under CC BY-SA 4.0 as a whole.

The entries of OpenShift and Satellite are drawn from the [Red Hat Security Data](https://security.access.redhat.com/data/), © Red Hat, under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Each one links to the original advisory. The versions were extracted by this robot; Red Hat has not reviewed them.

The entries of Cisco's products quote its [security advisories](https://sec.cloudapps.cisco.com/security/center/publicationListing.x), © Cisco, and link to each of them: the number of the CVE, the name of the product, and the rows that give the versions, never a paragraph. The versions were extracted by this robot; Cisco has not reviewed them, and its page is the one that counts. This product uses the NVD API but is not endorsed or certified by the NVD.
