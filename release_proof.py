# { "Depends": "py-genlayer:1jb45aa8ynh2a9c9xn3b7qqh8sm5q93hwfp7jqmwsfhh8jpz09h6" }

import json
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from genlayer import *


@allow_storage
@dataclass
class ReleaseRecord:
    registrant: str
    project: str
    claimed_version: str     # normalized, e.g. "1.2" or "1.2.3"
    release_url: str
    mirror_url: str
    status: str              # REGISTERED / PENDING / CONFIRMED_FINAL /
                             # CONFLICTED / NOT_FOUND / OVERTURNED
    version_a: str           # canonical version read from release_url
    version_b: str           # canonical version read from mirror_url
    date_a: str              # ISO yyyy-mm-dd or ""
    date_b: str              # ISO yyyy-mm-dd or ""
    registered_at: u256
    verified_at: u256        # 0 until verified
    challenge_deadline: u256  # 0 unless PENDING was opened
    check_count: u256        # verify + challenge attempts


@allow_storage
@dataclass
class ReleaseCheck:
    release_id: str
    checker: str
    kind: str                # VERIFY / CHALLENGE
    version_a: str           # VERIFY: release page; CHALLENGE: counter page
    version_b: str           # VERIFY: mirror page; CHALLENGE: ""
    result: str              # status after the check
    checked_at: u256


class ReleaseProof(gl.Contract):
    """
    ReleaseProof — two-source software release attestation with
    deterministic semver comparison and an optimistic challenge
    lifecycle.

    WHY THIS EXISTS. "Project X shipped version 1.2.3" is asserted
    in announcements, changelogs and package registries, but the
    sources routinely disagree: a registry page lags the release
    notes, a mirror serves a stale build, a tag is moved after the
    fact. Nothing on-chain binds a claimed version to what two
    independent public pages actually said at check time.
    ReleaseProof stores exactly that: the claim, the two sources,
    the versions and dates read from them by validator consensus,
    and a verdict computed in contract code — not by an LLM.

    THE MECHANISM.

      1. REGISTER. Anyone registers (project, claimed_version,
         release_url, mirror_url). The claimed version is parsed
         DETERMINISTICALLY in code: an optional leading "v" is
         stripped and the remainder must be 2 or 3 dot-separated
         numeric parts, each 1..6 digits; it is stored normalized
         (leading zeros dropped). The two URLs must sit on
         DIFFERENT hosts — enforced in code before anything is
         stored — so one operator cannot corroborate itself.
      2. VERIFY. One consensus round renders BOTH pages (6,000
         chars each) and a single LLM extraction reads, per page,
         the version string written for the project and its
         release date. Extraction output is canonicalized in code
         inside the non-deterministic block (version: lower-cased,
         "v" prefix stripped, only digits and dots kept; date:
         kept only if it is a well-formed yyyy-mm-dd), and the
         resulting four-field JSON must match exactly across
         validators under the strict equivalence principle. No
         free text enters consensus, so validators agree on facts,
         not phrasing.
      3. DETERMINISTIC VERDICT. The match test is pure code: a
         found version matches the claim if it equals it, or one
         is a dot-boundary prefix of the other ("1.2" matches
         "1.2.3", never "1.20"). Both sources match -> PENDING and
         a challenge window opens. Exactly one matches while the
         other names a different version -> CONFLICTED. Neither
         matches (including a silent second source) -> NOT_FOUND.
         The LLM never decides the verdict; it only reads.
      4. CHALLENGE AND FINALIZE. While PENDING and inside the
         window (default 48 hours), anyone may challenge with a
         counter-source on a third host, distinct from both
         originals. One consensus round extracts the version that
         page states for the project; a non-empty version that
         does not match the claim overturns the record
         (OVERTURNED, terminal), otherwise it stands. After the
         deadline anyone may finalize — CONFIRMED_FINAL is purely
         deterministic (state + transaction time) and is the only
         state meaning "this release claim stood up to public
         dispute from an independent host".

    HOW THIS DIFFERS FROM OUR EARLIER CONTRACTS. FactAnchor
    snapshots arbitrary page facts; CrossCheck corroborates a
    free-text claim across two pages; QuoteAttest proves a
    quotation exists verbatim; EventVerify resolves event
    outcomes; PriceGuard computes a numeric price deviation;
    GrantGate scores a milestone rubric; SiteClaim binds a wallet
    to a host via a challenge token. ReleaseProof's subject is a
    CLAIMED SOFTWARE VERSION: its core is deterministic semver
    parsing and dot-boundary prefix comparison in code, its guard
    is an independent-host rule applied to both the mirror and any
    challenger, and its lifecycle is register -> verify ->
    challenge/finalize. No earlier contract parses or compares
    version numbers.
    """

    releases: TreeMap[str, ReleaseRecord]
    release_ids: DynArray[str]
    release_count: u256
    checks: TreeMap[str, ReleaseCheck]
    check_count_total: u256
    check_index_lists: TreeMap[str, str]
    challenge_window_seconds: u256

    # Default dispute window: 48 hours. Deployments may override
    # it via the constructor argument (bounds: 1 minute .. 30 days).
    DEFAULT_WINDOW_SECONDS = 172800
    # Render window per source page, in characters.
    RENDER_WINDOW = 6000

    def __init__(self, challenge_window_seconds: int = 0):
        window = int(challenge_window_seconds)
        if window <= 0:
            window = self.DEFAULT_WINDOW_SECONDS
        if window < 60:
            window = 60
        if window > 30 * 24 * 3600:
            window = 30 * 24 * 3600
        self.challenge_window_seconds = u256(window)
        self.release_count = u256(0)
        self.check_count_total = u256(0)

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _now(self) -> int:
        # Deterministic transaction time. GenVM pins the clock to
        # the transaction timestamp, so the leader and every
        # validator see the same value.
        try:
            raw = gl.message_raw.get("datetime")
            if raw:
                dt = datetime.fromisoformat(str(raw).replace("Z", "+00:00"))
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=timezone.utc)
                return int(dt.timestamp())
        except Exception:
            pass
        return int(time.time())

    def _validate_url(self, url: str) -> str:
        cleaned = url.strip()
        if not (cleaned.startswith("https://") or cleaned.startswith("http://")):
            raise Exception("URL must start with http:// or https://")
        if len(cleaned) > 512:
            raise Exception("URL must be at most 512 characters")
        return cleaned

    def _host_of(self, url: str) -> str:
        # Deterministic host extraction: scheme://host[:port]/...
        rest = url.split("://", 1)[1] if "://" in url else url
        host = rest.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
        host = host.split("@")[-1].split(":")[0].strip().lower()
        if host.startswith("www."):
            host = host[4:]
        return host

    def _normalize(self, text: str) -> str:
        out = []
        last_space = True
        for ch in str(text).lower():
            if ch.isalnum() or ch == "-":
                out.append(ch)
                last_space = False
            elif not last_space:
                out.append(" ")
                last_space = True
        return "".join(out).strip()

    def _parse_claimed_version(self, raw: str) -> str:
        # Deterministic semver parse: strip an optional leading
        # "v", then require 2 or 3 dot-separated numeric parts,
        # each 1..6 digits. Stored normalized (leading zeros
        # dropped, parts re-joined with dots).
        cleaned = raw.strip()
        if len(cleaned) == 0 or len(cleaned) > 32:
            raise Exception("Claimed version must be 1..32 characters")
        if cleaned[0] in ("v", "V"):
            cleaned = cleaned[1:]
        parts = cleaned.split(".")
        if len(parts) not in (2, 3):
            raise Exception(
                "Claimed version must have 2 or 3 dot-separated numeric parts"
            )
        normalized = []
        for part in parts:
            if len(part) < 1 or len(part) > 6 or not part.isdigit():
                raise Exception(
                    "Each version part must be 1..6 digits"
                )
            normalized.append(str(int(part)))
        return ".".join(normalized)

    def _canon_version(self, raw) -> str:
        # Canonicalize an extracted version string in code:
        # lower-case, strip a leading "v", keep only [0-9.].
        # Anything else (suffixes like "-rc1", build metadata)
        # is dropped, never interpreted.
        text = str(raw if raw is not None else "").strip().lower()
        if text.startswith("v"):
            text = text[1:]
        kept = "".join(ch for ch in text if ch.isdigit() or ch == ".")
        return kept.strip(".")

    def _canon_date(self, raw) -> str:
        # Keep only a well-formed ISO yyyy-mm-dd date; anything
        # else canonicalizes to "".
        text = str(raw if raw is not None else "").strip()
        parts = text.split("-")
        if len(parts) != 3:
            return ""
        year, month, day = parts
        if len(year) != 4 or len(month) != 2 or len(day) != 2:
            return ""
        if not (year.isdigit() and month.isdigit() and day.isdigit()):
            return ""
        if not (1970 <= int(year) <= 2100):
            return ""
        if not (1 <= int(month) <= 12):
            return ""
        if not (1 <= int(day) <= 31):
            return ""
        return text

    def _version_matches(self, found: str, claimed: str) -> bool:
        # Deterministic dot-boundary prefix match: "1.2" matches
        # "1.2.3" and "1.2.3" matches "1.2", but "1.2" never
        # matches "1.20". An empty found version never matches.
        if not found:
            return False
        if found == claimed:
            return True
        if found.startswith(claimed + "."):
            return True
        if claimed.startswith(found + "."):
            return True
        return False

    def _extract_two(self, project: str, url_a: str, url_b: str) -> dict:
        # One consensus round over both pages: render each, one
        # LLM extraction for both, canonicalize in code, and
        # require exact agreement on the four fact fields only.
        def run_extraction() -> str:
            page_a = str(gl.nondet.web.render(url_a, mode="text"))[:6000]
            page_b = str(gl.nondet.web.render(url_b, mode="text"))[:6000]
            task = f"""
You are reading two web pages about a software project. Use ONLY
the page content below; never guess and never rely on prior
knowledge.

Project: {project}

Page A content:
{page_a}

Page B content:
{page_b}

For EACH page, report the version of the project that the page
presents as its current or latest release, exactly as written on
the page (for example "v1.2.3" or "1.2"), and that release's date
in ISO yyyy-mm-dd form if the page states one. If a page lists
several versions, take the one it identifies as latest, current
or stable; if none is so identified, take the first version
prominently presented for the project. If a page does not state
a version for the project at all, use "" for its version. If it
does not state a release date, use "" for its date. Never invent
a version or a date.

Respond in JSON:
{{
    "version_a": str, // version as written on page A, or ""
    "version_b": str, // version as written on page B, or ""
    "date_a": str,    // release date on page A, yyyy-mm-dd or ""
    "date_b": str     // release date on page B, yyyy-mm-dd or ""
}}
It is mandatory that you respond only using the JSON format above,
nothing else. Your output must be only JSON without any formatting
prefix or suffix, perfectly parsable by a JSON parser.
            """
            result = gl.nondet.exec_prompt(task).replace("```json", "").replace("```", "")
            parsed = json.loads(result)
            return json.dumps(
                {
                    "version_a": self._canon_version(parsed.get("version_a", "")),
                    "version_b": self._canon_version(parsed.get("version_b", "")),
                    "date_a": self._canon_date(parsed.get("date_a", "")),
                    "date_b": self._canon_date(parsed.get("date_b", "")),
                },
                sort_keys=True,
            )

        extracted = json.loads(gl.eq_principle.strict_eq(run_extraction))
        return {
            "version_a": self._canon_version(extracted.get("version_a", "")),
            "version_b": self._canon_version(extracted.get("version_b", "")),
            "date_a": self._canon_date(extracted.get("date_a", "")),
            "date_b": self._canon_date(extracted.get("date_b", "")),
        }

    def _extract_counter(self, project: str, counter_url: str) -> str:
        # One consensus round over the counter-source: extract the
        # version it states for the project, canonicalize in code,
        # require exact agreement on that single field.
        def run_extraction() -> str:
            page = str(gl.nondet.web.render(counter_url, mode="text"))[:6000]
            task = f"""
You are reading a web page about a software project. Use ONLY
the page content below; never guess and never rely on prior
knowledge.

Project: {project}

Page content:
{page}

Report the version of the project that the page presents as its
current or latest release, exactly as written on the page (for
example "v1.2.3" or "1.2"). If the page lists several versions,
take the one it identifies as latest, current or stable; if none
is so identified, take the first version prominently presented
for the project. If the page does not state a version for the
project at all, use "". Never invent a version.

Respond in JSON:
{{
    "version_counter": str // version as written on the page, or ""
}}
It is mandatory that you respond only using the JSON format above,
nothing else. Your output must be only JSON without any formatting
prefix or suffix, perfectly parsable by a JSON parser.
            """
            result = gl.nondet.exec_prompt(task).replace("```json", "").replace("```", "")
            parsed = json.loads(result)
            return json.dumps(
                {
                    "version_counter": self._canon_version(
                        parsed.get("version_counter", "")
                    )
                },
                sort_keys=True,
            )

        extracted = json.loads(gl.eq_principle.strict_eq(run_extraction))
        return self._canon_version(extracted.get("version_counter", ""))

    def _record_check(self, release_id, kind, version_a, version_b, result):
        index = str(int(self.check_count_total))
        self.checks[index] = ReleaseCheck(
            release_id=release_id,
            checker=str(gl.message.sender_address),
            kind=kind,
            version_a=version_a,
            version_b=version_b,
            result=result,
            checked_at=u256(self._now()),
        )
        self.check_count_total = u256(int(self.check_count_total) + 1)
        if release_id in self.check_index_lists and self.check_index_lists[release_id]:
            self.check_index_lists[release_id] = (
                self.check_index_lists[release_id] + "," + index
            )
        else:
            self.check_index_lists[release_id] = index

    # ------------------------------------------------------------------
    # Public write methods — the state machine
    # ------------------------------------------------------------------

    @gl.public.write
    def register_release(
        self,
        project: str,
        claimed_version: str,
        release_url: str,
        mirror_url: str,
    ) -> None:
        clean_project = project.strip()
        if len(clean_project) < 2 or len(clean_project) > 120:
            raise Exception("Project name must be 2..120 characters")
        if not self._normalize(clean_project):
            raise Exception("Project name must contain letters or digits")
        normalized_version = self._parse_claimed_version(claimed_version)
        clean_release = self._validate_url(release_url)
        clean_mirror = self._validate_url(mirror_url)
        if self._host_of(clean_release) == self._host_of(clean_mirror):
            raise Exception(
                "Release and mirror URLs must be on different hosts"
            )
        release_id = str(int(self.release_count))
        self.release_count = u256(int(self.release_count) + 1)
        self.releases[release_id] = ReleaseRecord(
            registrant=str(gl.message.sender_address),
            project=clean_project,
            claimed_version=normalized_version,
            release_url=clean_release,
            mirror_url=clean_mirror,
            status="REGISTERED",
            version_a="",
            version_b="",
            date_a="",
            date_b="",
            registered_at=u256(self._now()),
            verified_at=u256(0),
            challenge_deadline=u256(0),
            check_count=u256(0),
        )
        self.release_ids.append(release_id)

    @gl.public.write
    def verify_release(self, release_id: str) -> None:
        clean_id = release_id.strip()
        if clean_id not in self.releases:
            raise Exception("Release not found")
        record = self.releases[clean_id]
        if record.status != "REGISTERED":
            raise Exception("Only a REGISTERED release can be verified")
        extracted = self._extract_two(
            record.project, record.release_url, record.mirror_url
        )
        now = self._now()
        match_a = self._version_matches(
            extracted["version_a"], record.claimed_version
        )
        match_b = self._version_matches(
            extracted["version_b"], record.claimed_version
        )
        if match_a and match_b:
            record.status = "PENDING"
            record.challenge_deadline = u256(
                now + int(self.challenge_window_seconds)
            )
        elif (match_a and extracted["version_b"]) or (
            match_b and extracted["version_a"]
        ):
            # Exactly one source agrees and the other names a
            # different version: the sources conflict.
            record.status = "CONFLICTED"
        else:
            # Neither source matches (a silent second source
            # cannot corroborate the claim either).
            record.status = "NOT_FOUND"
        record.version_a = extracted["version_a"]
        record.version_b = extracted["version_b"]
        record.date_a = extracted["date_a"]
        record.date_b = extracted["date_b"]
        record.verified_at = u256(now)
        record.check_count = u256(int(record.check_count) + 1)
        self.releases[clean_id] = record
        self._record_check(
            clean_id,
            "VERIFY",
            extracted["version_a"],
            extracted["version_b"],
            record.status,
        )

    @gl.public.write
    def challenge_release(self, release_id: str, counter_url: str) -> None:
        clean_id = release_id.strip()
        if clean_id not in self.releases:
            raise Exception("Release not found")
        record = self.releases[clean_id]
        if record.status != "PENDING":
            raise Exception("Only a PENDING release can be challenged")
        now = self._now()
        if now > int(record.challenge_deadline):
            raise Exception("The challenge window has closed")
        clean_counter = self._validate_url(counter_url)
        counter_host = self._host_of(clean_counter)
        if counter_host in (
            self._host_of(record.release_url),
            self._host_of(record.mirror_url),
        ):
            raise Exception(
                "Counter-source must be on a host different from both sources"
            )
        version_counter = self._extract_counter(record.project, clean_counter)
        if version_counter and not self._version_matches(
            version_counter, record.claimed_version
        ):
            record.status = "OVERTURNED"
        record.check_count = u256(int(record.check_count) + 1)
        self.releases[clean_id] = record
        self._record_check(
            clean_id, "CHALLENGE", version_counter, "", record.status
        )

    @gl.public.write
    def finalize_release(self, release_id: str) -> None:
        clean_id = release_id.strip()
        if clean_id not in self.releases:
            raise Exception("Release not found")
        record = self.releases[clean_id]
        if record.status != "PENDING":
            raise Exception("Only a PENDING release can be finalized")
        now = self._now()
        if now <= int(record.challenge_deadline):
            raise Exception("The challenge window is still open")
        record.status = "CONFIRMED_FINAL"
        self.releases[clean_id] = record

    # ------------------------------------------------------------------
    # Public view methods
    # ------------------------------------------------------------------

    def _release_dict(self, release_id: str, r: ReleaseRecord) -> dict:
        return {
            "release_id": release_id,
            "registrant": r.registrant,
            "project": r.project,
            "claimed_version": r.claimed_version,
            "release_url": r.release_url,
            "mirror_url": r.mirror_url,
            "status": r.status,
            "version_a": r.version_a,
            "version_b": r.version_b,
            "date_a": r.date_a,
            "date_b": r.date_b,
            "registered_at": int(r.registered_at),
            "verified_at": int(r.verified_at),
            "challenge_deadline": int(r.challenge_deadline),
            "check_count": int(r.check_count),
        }

    @gl.public.view
    def get_release(self, release_id: str) -> dict:
        clean_id = release_id.strip()
        if clean_id not in self.releases:
            raise Exception("Release not found")
        return self._release_dict(clean_id, self.releases[clean_id])

    @gl.public.view
    def get_release_count(self) -> int:
        return int(self.release_count)

    @gl.public.view
    def list_releases(self, offset: str, limit: str) -> dict:
        try:
            off = int(offset)
            lim = int(limit)
        except Exception:
            raise Exception("offset and limit must be integers")
        if off < 0:
            raise Exception("offset must be >= 0")
        if lim < 1:
            lim = 1
        if lim > 100:
            lim = 100
        total = int(self.release_count)
        entries = []
        for i in range(off, min(off + lim, total)):
            rid = self.release_ids[i]
            r = self.releases[rid]
            entries.append(
                {
                    "release_id": rid,
                    "project": r.project,
                    "claimed_version": r.claimed_version,
                    "status": r.status,
                    "version_a": r.version_a,
                    "version_b": r.version_b,
                    "challenge_deadline": int(r.challenge_deadline),
                }
            )
        return {
            "total": total,
            "offset": off,
            "limit": lim,
            "returned": len(entries),
            "entries": entries,
        }

    @gl.public.view
    def get_check_count(self) -> int:
        return int(self.check_count_total)

    @gl.public.view
    def get_release_checks(self, release_id: str) -> dict:
        clean_id = release_id.strip()
        if clean_id in self.check_index_lists and self.check_index_lists[clean_id]:
            indices = self.check_index_lists[clean_id].split(",")
        else:
            indices = []
        entries = []
        for idx in indices:
            c = self.checks[idx]
            entries.append(
                {
                    "index": int(idx),
                    "checker": c.checker,
                    "kind": c.kind,
                    "version_a": c.version_a,
                    "version_b": c.version_b,
                    "result": c.result,
                    "checked_at": int(c.checked_at),
                }
            )
        return {"release_id": clean_id, "total": len(entries), "entries": entries}

    @gl.public.view
    def get_challenge_window_seconds(self) -> int:
        return int(self.challenge_window_seconds)
