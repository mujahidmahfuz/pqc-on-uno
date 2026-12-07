# make_it_alive: publishing guide

How to take this repository from a folder on your disk to a public, citable, discoverable project. Written 2026-12-07. Everything here is ordered: do the steps in sequence. Venue rules and deadlines change, so **check each venue's current page before you submit**; nothing below should be treated as a guaranteed fact about a venue.

---

## 0. What you are publishing, in one paragraph

An experimental feasibility study: which NIST PQC parameter sets run on an Arduino UNO R3 (2 KB RAM), with measured results, an AVR-emulator NIST-vector harness, a catalogue of obstacles, and several streaming designs. ML-KEM runs fully; SLH-DSA runs in one direction each; ML-DSA-44 is partly done; Falcon signing is ruled out. See `docs/STATUS_REPORT.md`.

**Be careful with claims.** No literature search was done to check novelty. Do not write "first" or "novel" until you have searched (see step 7). Prior art exists for PQC on small microcontrollers (for example work on Cortex-M0/M4 and some 8-bit AVR ports), so the defensible claims are the specific ones: *the full parameter set, on a stock 2 KB UNO, with these streaming techniques, with emulator-verified NIST vectors*.

---

## 1. Before the first push (about 30 minutes)

- [ ] **Fill in your name.** Replace `[YOUR NAME]` in `LICENSE` and the placeholders in `CITATION.cff` (family name, given name, GitHub user).
- [ ] **Decide how you appear.** Real name, or a handle. Once pushed, git history is permanent. Check `git config user.name` and `user.email` *before* committing: use a GitHub no-reply address (Settings, Emails, "Keep my email private") if you do not want your real email in history.
- [ ] **Read `THIRD_PARTY_NOTICES.md`** and do its "to do" list (licence headers on `fips202.c`, `kem.c`, `ntt.c`, `indcpa.c`; ACVP file terms).
- [ ] **Scan once more for personal data.** From the repo root: `grep -rIniE "your-surname|your-email|C:\\\\Users"`. The builder already scrubbed absolute paths; this catches anything new.
- [ ] **Skim the big text files.** `docs/problem_faced.txt` (about 2 000 lines) and `docs/notes/llm-wiki2.txt` are working logs. They contain frank mistakes and dead ends, which is valuable, but read them for anything you would not want public.
- [ ] **Decide about the `.docx` report.** `docs/PQC_on_Arduino_UNO_Final_Report.docx` is an older report and may be outdated (it predates the ML-KEM corrections). Either delete it or regenerate it from `docs/STATUS_REPORT.md`.
- [ ] **Run the checks**: compile a sketch in the Arduino IDE; run `bash ml-dsa/ml-dsa-44/RAM_PROBE/build_check.sh`; run `node tools/mlkem_nist_test/run.js 5`.

Left out on purpose: build outputs and binaries, scratch logs, the liboqs checkout, pictures, PC-side generator scratch folders, the PQC-Restore proposal documents, backups, and old Word narratives.

---

## 2. Create the GitHub repository

1. On github.com: **New repository**. Name suggestion: `pqc-on-uno`. Public. **Do not** tick "Add README/licence/.gitignore" (you already have them).
2. In a terminal inside this folder (`pqc-on-uno/`):

```bash
git init -b main
git add .
git status          # read the list; nothing surprising?
git commit -m "feat: initial public release of PQC-on-UNO study"
git remote add origin https://github.com/<you>/pqc-on-uno.git
git push -u origin main
```

3. Repository settings:
   - **About** box: description ("NIST post-quantum cryptography on an Arduino UNO R3 (2 KB RAM): what runs, what doesn't, and why"), website, and **topics**: `post-quantum-cryptography`, `pqc`, `ml-kem`, `ml-dsa`, `slh-dsa`, `falcon`, `arduino`, `avr`, `embedded`, `cryptography`, `kyber`, `dilithium`, `sphincs`.
   - Enable **Issues** and **Discussions**.
   - Add a **`SECURITY.md`** saying "research code, not for production; report bugs as issues".
4. Optional: a GitHub Release `v0.1.0` (see step 3, which makes it citable).

---

## 3. Get a DOI (Zenodo): do this right after the push

A DOI makes the repository citable and permanent.

1. Sign in to https://zenodo.org with GitHub.
2. Zenodo, GitHub settings: switch **on** the `pqc-on-uno` repository.
3. On GitHub, create a Release `v0.1.0`. Zenodo archives it and issues a DOI.
4. Add the DOI badge to `README.md` and the DOI to `CITATION.cff`.

Cost: free. GitHub shows a "Cite this repository" button once `CITATION.cff` is valid.

---

## 4. Maker and developer communities (visibility)

Aim these at people who will actually try the sketches. Lead with a photo of the board and one headline result, not the whole story.

| Venue | What to post | Notes |
|---|---|---|
| **Hackaday.io** | Project page with the results table and a video or photo of the Serial Monitor | Good fit for "post-quantum on 2 KB". Can also submit a tip to Hackaday blog |
| **Arduino Project Hub** (projecthub.arduino.cc) | Short write-up with the ML-KEM sketch | Check current submission rules |
| **Arduino Forum** (forum.arduino.cc) | Link post in a relevant section | Read the posting rules first |
| **Reddit**: r/arduino, r/crypto, r/embedded, r/netsec (read each sub's self-promotion rules) | Link plus two honest sentences | Do not post to all on the same day |
| **Hacker News** ("Show HN") | Title like "Show HN: NIST post-quantum KEM on an Arduino UNO (2 KB RAM)" | Post on a weekday morning US time; be available to answer |
| **Lobsters** | Same, if you have an invite | |
| **Mastodon / X / Bluesky / LinkedIn** | One thread with a table image | Tag `#PQC #Arduino #cryptography` |

---

## 5. The cryptography and security community (credibility)

| Venue | Why | How |
|---|---|---|
| **NIST pqc-forum** (Google Group, `pqc-forum@list.nist.gov`) | The main PQC discussion list | Short announcement with the link. Subscribe first and read the tone |
| **Post-Quantum Cryptography Alliance (PQCA, Linux Foundation)**: mlkem-native, liboqs | Maintainers care about embedded ports | Open a Discussion or email a maintainer rather than a cold issue |
| **liboqs / pqm4 / pqm3 communities** | Closest existing work on microcontrollers (Cortex-M) | Compare against pqm4's benchmarking methodology. Cite them |
| **IACR ePrint Archive** (eprint.iacr.org) | Fast, citable preprint for crypto engineering | Needs an account and a PDF; submissions are lightly moderated. Choose category "Implementation" |
| **arXiv cs.CR** | Wider CS audience | First-time authors usually need an **endorsement** from an existing cs.CR author. Allow time. Check current policy |
| **crypto.stackexchange.com / reverseengineering** | Answer questions with a link where relevant | Do not spam |

---

## 6. Peer-reviewed venues (optional, slower, higher credibility)

This work is a **systems/implementation study**. The realistic targets are implementation-focused:

| Venue | Type | Fit |
|---|---|---|
| **IACR Transactions on Cryptographic Hardware and Embedded Systems (TCHES)** | Journal, rolling issues | Strongest fit for embedded implementation results, but expects novelty and rigorous benchmarking; compare with pqm4 |
| **IACR Communications in Cryptology** | Journal | If you frame a clear technical contribution |
| **PQCrypto / ACNS / Latincrypt / AFRICACRYPT workshops** | Conferences, workshops | Implementation papers welcome; lower bar than TCHES |
| **IEEE Embedded Systems Letters / ACM TECS** | Journals | Embedded-systems framing |
| **Workshop on Security of IoT / Lightweight crypto workshops** | Workshops | Check for a call near you |
| **Student or hobbyist tracks** (CHES poster/rump sessions, university symposia) | Posters | Low barrier, good for first exposure |

Practical notes:

- Check **submission deadlines and anonymity rules**. Some venues forbid a prior public repo that reveals the author; many allow preprints. Read the CFP before posting an ePrint if you intend to submit.
- Reviewers will ask: *what is new compared with existing 8-bit AVR PQC work?* Prepare a related-work table (step 7).
- The honest findings are the contribution: the **emulator found bugs that self-consistency tests missed**, the **timing model that predicted a 38-minute run to 0.13 %**, and the **"can produce a signature it cannot hold"** result for SLH-DSA-128f.
- A single board and single runs will be called out. Repeat key measurements (several boards, several runs) before a journal submission.

---

## 7. Do a literature check first (1–2 days, strongly recommended)

Search for existing work before claiming anything:

- Google Scholar / IACR ePrint / arXiv: "post-quantum" with "AVR", "ATmega", "Arduino", "8-bit", "2 KB RAM", "ML-KEM", "Kyber", "SPHINCS+", "Dilithium", "Falcon".
- Compare against: **pqm4**, **pqm3**, **PQClean**, and any published 8-bit AVR Kyber or SPHINCS+ results.
- Build a table: *work, platform, RAM, algorithm, what is measured*. Position your contribution against it honestly. If something is already done, say so and cite it.

---

## 8. After publishing

- **Pin** the repository on your GitHub profile.
- **Respond** to issues within a few days; first impressions matter.
- **Tag releases** (`v0.2.0` ...) as you add ML-DSA-44 verify, sign, and the remaining parameter sets. Zenodo mints a new DOI version for each.
- **Keep `docs/STATUS_REPORT.md` the single source of truth.** Update the table when a result changes. Never let the README claim more than the report.
- **Keep a changelog** (`CHANGELOG.md`).
- **Security-related findings**: if you ever find a flaw in someone else's library while doing this, report it privately to its maintainers first. (All defects recorded so far, NW-1 to NW-11, were in this project's own code.)

---

## 9. Suggested order, with time estimates

| Step | Action | Time |
|---|---|---|
| 1 | Pre-push checklist (§1) | 30–60 min |
| 2 | Create repo and push (§2) | 15 min |
| 3 | Zenodo DOI (§3) | 10 min |
| 4 | Literature check (§7) | 1–2 days |
| 5 | Hackaday.io page and one social post (§4) | 1–2 hours |
| 6 | pqc-forum announcement (§5) | 30 min |
| 7 | IACR ePrint or arXiv preprint (§5) | a few days to write the PDF |
| 8 | Choose a peer-reviewed venue (§6) and check the CFP | later |

---

## 10. Honest caveats to keep in the README, always

- Research code, **not for production**.
- **No approved RNG** on the UNO, so a bare UNO cannot meet FIPS 203's RNG requirement.
- **No power, EM or fault protection.** Timing only.
- ML-KEM-1024 uses a **PC relay for ciphertext** (no crypto on the PC).
- SLH-DSA-128s signing time (about 13 h) is a **projection** validated on 128f, not a measured 128s run.
- ML-DSA-44 is **partial** and not yet shown byte-exact against FIPS 204.
- Emulator vector conformance is **not certification**.
