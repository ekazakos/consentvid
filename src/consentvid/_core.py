"""ConsentVid's contributor core: sessions, settings, and every write to a
contributor's repo (register, attach, contribute, revoke).

This is the single implementation behind both the public Python API
(``consentvid.api``) and the CLI (``consentvid.cli``): every gate lives here
(local validation, the bot-label and AI-preference checks, metadata
stripping, the atomic applyWrites with the consent as the video's sidecar).
It never prompts. Progress and warnings go to a reporter: the CLI installs
one that prints; otherwise they go to the ``consentvid`` logger.
"""

from __future__ import annotations

import contextlib
import contextvars
import json
import logging
import os
import re
import shutil
import tempfile
import time
from collections.abc import Callable
from datetime import UTC, date, datetime, timedelta
from pathlib import Path

from atproto import Client
from atproto_client.exceptions import AtProtocolError, NetworkError
from dotenv import dotenv_values

from consentvid import versions
from consentvid.errors import (
    AlreadyRegistered,
    Cancelled,
    ConfigError,
    ConsentVidError,
    RateLimited,
    UsageError,
)
from consentvid.paths import secure_dir, write_private
from consentvid.records import (
    CONSENT_FOR_VIDEO,
    CONSENT_NSIDS,
    CONSENT_V2_NSID,
    RECORD_NSIDS,
    VIDEO_FOR_CONSENT,
    VIDEO_MIME_TYPES,
    VIDEO_NSID,
    VIDEO_NSIDS,
    VIDEO_V2_NSID,
    format_dt,
    hash_file,
    mime_for,
    now_iso,
    parse_at_uri,
    parse_dt,
    raw_cid_from_sha256,
    safe_text,
    to_dict,
)
from consentvid.validate import validate_in_repo, write_policy_errors
from consentvid.versions import PDS_KIND

# ------------------------------------------------------------ reporting ------

Reporter = Callable[[str, str], None]
"""``reporter(level, message)``; level is "info", "success" or "warning"."""

_log = logging.getLogger("consentvid")
_reporter: contextvars.ContextVar[Reporter | None] = contextvars.ContextVar("consentvid_reporter", default=None)


def set_reporter(reporter: Reporter | None) -> contextvars.Token:
    """Route progress messages and warnings to ``reporter`` (None: the
    ``consentvid`` logger). Returns a token for ``reset_reporter``."""
    return _reporter.set(reporter)


def reset_reporter(token: contextvars.Token) -> None:
    _reporter.reset(token)


def _emit(level: str, message: str) -> None:
    reporter = _reporter.get()
    if reporter is not None:
        reporter(level, message)
    else:
        _log.log(logging.WARNING if level == "warning" else logging.INFO, message)


def _info(message: str) -> None:
    _emit("info", message)


def _success(message: str) -> None:
    _emit("success", message)


def _note_strict_validation(validate) -> None:
    """Strict PDS validation is refused by every reference PDS today, and
    only after the bytes are uploaded: say so (the CLI also asks first)."""
    if _validate_flag(validate) is True:
        _warn(
            "strict PDS validation (validate=True / CONSENTVID_VALIDATE) will likely be rejected by your PDS "
            "('Unknown lexicon type': no PDS resolves third-party lexicons yet); uploaded bytes would then be "
            "cleaned up"
        )


# ------------------------------------------------------------ plumbing -------


CONFIG_DIR = Path(os.environ.get("CONSENTVID_HOME", Path.home() / ".consentvid"))


SESSION_PATH = CONFIG_DIR / "session.txt"


# Settings an env file may set. Never CONSENTVID_HOME (read at import time),
# the env-file pointer itself, or the insecure-transport escape hatch, and
# never anything outside our prefix (HTTPS_PROXY, SSL_CERT_FILE, ... would
# subvert the TLS trust in plc.directory that resync relies on).
_ENV_PREFIX = "CONSENTVID_"


_ENV_FILE_DENY = frozenset({"CONSENTVID_HOME", "CONSENTVID_ENV_FILE", "CONSENTVID_ALLOW_INSECURE"})


def _checkout_env() -> Path | None:
    """The source checkout's .env (editable installs), if this really is one."""
    root = Path(__file__).resolve().parents[2]
    try:
        if 'name = "consentvid"' in (root / "pyproject.toml").read_text(encoding="utf-8"):
            return root / ".env"
    except OSError:
        pass
    return None


def _env_files() -> list[Path]:
    """Env files in precedence order. Never the current directory or its
    parents: datasets are downloaded and opened there, and a planted .env
    could redirect credentials or the DID-resolution trust root."""
    files = []
    explicit = os.environ.get("CONSENTVID_ENV_FILE")  # real environment only
    if explicit:
        files.append(Path(explicit).expanduser())
    files.append(CONFIG_DIR / "config.env")
    checkout = _checkout_env()
    if checkout:
        files.append(checkout)
    return files


def _env_file_too_open(path: Path) -> bool:
    try:
        return bool(path.stat().st_mode & 0o077)
    except OSError:
        return False


def _apply_env_files() -> None:
    """Settings precedence: real env > $CONSENTVID_ENV_FILE >
    ~/.consentvid/config.env > the source checkout's .env. Only CONSENTVID_*
    keys are taken from files."""
    for path in _env_files():
        if not path.is_file():
            continue
        if _env_file_too_open(path):
            _warn(f"{path} may contain credentials but is readable by other users: chmod 600 {path}")
        for key, value in dotenv_values(path, interpolate=False).items():
            if (
                key.startswith(_ENV_PREFIX)
                and key not in _ENV_FILE_DENY
                and value is not None
                and key not in os.environ
            ):
                os.environ[key] = value


def _load_env() -> None:
    _apply_env_files()


def _secure_config_dir() -> None:
    secure_dir(CONFIG_DIR)


def _safe(s) -> str:
    """An untrusted value, safe to print: control/format characters (ESC, CR,
    BEL, bidi overrides, U+2028, ...) become visible escapes."""
    return safe_text(s)


def _xrpc_message(e: AtProtocolError) -> str:
    content = getattr(getattr(e, "response", None), "content", None)
    err, msg = getattr(content, "error", None), getattr(content, "message", None)
    if err or msg:
        return _safe(f"{err or 'Error'}: {msg or ''}".strip())
    if isinstance(e, NetworkError):
        return f"network error talking to the PDS: {_safe(e)}"
    return _safe(str(e) or type(e).__name__)


def _safe_lines(msg: str) -> str:
    """Like _safe, but keeps the message's own line breaks."""
    return "\n".join(_safe(line) for line in str(msg).split("\n"))


def _warn(msg: str) -> None:
    # Callers wrap untrusted values in _safe(); this is the backstop.
    _emit("warning", _safe_lines(msg))


_DEFAULT_SERVICE = "https://bsky.social"


def _service_url() -> str:
    from consentvid.storage import require_https

    return require_https("CONSENTVID_SERVICE", os.environ.get("CONSENTVID_SERVICE") or _DEFAULT_SERVICE)


# The SDK's httpx client would use httpx's 5 s default: shorter than a PDS
# may take to commit a write, so a write that succeeded would be reported as
# failed (R3-06). Reads of untrusted hosts use identity's capped client.
_WRITE_TIMEOUT_S = 60.0


_CONNECT_TIMEOUT_S = 10.0


def _new_client(base_url: str | None = None) -> Client:
    import httpx
    from atproto_client.request import Request

    client = Client(
        base_url or _service_url(),
        request=Request(timeout=httpx.Timeout(_WRITE_TIMEOUT_S, connect=_CONNECT_TIMEOUT_S)),
    )

    # Persist every new or refreshed session; otherwise the cached refresh
    # token eventually expires and every command fails with ExpiredToken.
    def _save(_event, _session):
        _secure_config_dir()
        write_private(SESSION_PATH, client.export_session_string())

    client.on_session_change(_save)
    return client


def _throwaway_client() -> Client:
    """A client with no session-saving hook (for ending a cached session)."""
    import httpx
    from atproto_client.request import Request

    return Client(_service_url(), request=Request(timeout=httpx.Timeout(_WRITE_TIMEOUT_S, connect=_CONNECT_TIMEOUT_S)))


def _end_cached_session(*, strict: bool = False) -> bool:
    """End the cached session on the server that issued it: deleteSession
    with its REFRESH token, which revokes it (otherwise a replaced session
    stays usable until it expires, and `logout` can no longer reach it).
    Importing the session points the client at the session's own PDS.
    Best effort: errors (the old PDS may be unreachable, or the account
    deactivated there) are ignored, or raised with ``strict``. Returns True
    if the server confirmed it. The file itself is left to the caller."""
    if not SESSION_PATH.exists():
        return False
    try:
        _delete_session(_cached_session_client())
        return True
    except Exception:
        if strict:
            raise
        return False


def _cached_session_client() -> Client:
    """A throwaway client holding the cached session, pointed at the PDS
    that issued it (importing a session makes no request)."""
    client = _throwaway_client()
    client.login(session_string=SESSION_PATH.read_text().strip(), fetch_bsky_profile=False)
    return client


def _delete_session(client: Client) -> None:
    """deleteSession with the session's REFRESH token, which revokes it."""
    client.com.atproto.server.delete_session(headers=client._get_refresh_auth_headers(), ignore_session_check=True)


def _end_replaced_session(old: str) -> None:
    """After a new login: end the session it replaced (``old``, the cached
    session string) on the server that issued it. If that fails, the old
    session stays valid until it expires with nothing left on disk to end
    it: say so, and where."""
    pds = None
    try:
        client = _throwaway_client()
        client.login(session_string=old.strip(), fetch_bsky_profile=False)
        pds = _session_pds(client)
        _delete_session(client)
    except Exception:  # noqa: BLE001 — best effort, but never silent
        _warn(
            f"could not end the previous session on {_safe(pds or 'its PDS')}; revoke it in your account "
            "settings (for an app password: https://bsky.app/settings/app-passwords)"
        )
    else:
        _info("Ended the previous session.")
    if SESSION_PATH.exists() and SESSION_PATH.read_text() == old:
        SESSION_PATH.unlink(missing_ok=True)  # the new session was not saved over it: don't keep a dead one


def _login_replacing_session(identifier: str, password: str) -> Client:
    """`login` with credentials: sign in FIRST, and only once that worked end
    the cached session it replaces, on its own server (R3-13). A mistyped
    password, an unreachable PDS or a refused account therefore leaves the
    previous login in place (R2C-06e).

    The new session is saved over the cache file as soon as the PDS creates
    it. If signing in fails after that (a deactivated account, a session on
    the wrong PDS), that half-made session is ended and the previous file
    put back."""
    old = SESSION_PATH.read_text() if SESSION_PATH.exists() else None
    try:
        client = _session_client(identifier, password)
    except BaseException:
        if old is not None:
            current = SESSION_PATH.read_text() if SESSION_PATH.exists() else None
            if current != old:
                if current is not None:
                    _end_cached_session()  # the new session this failed login created
                _secure_config_dir()
                write_private(SESSION_PATH, old)
        raise
    if old is not None:
        _end_replaced_session(old)
    return client


def _set_me(client: Client, did: str, handle: str | None) -> None:
    """Who we are, from the session itself (no AppView profile lookup:
    Client.login's getProfile fails for accounts the Bluesky AppView
    doesn't index). 'handle.invalid' is shown as the DID."""
    import types

    shown = handle if handle and handle != "handle.invalid" else did
    client.me = types.SimpleNamespace(did=did, handle=shown)


def _session_client(identifier: str, password: str) -> Client:
    """Create a session on the account's OWN PDS: handle -> DID -> DID
    document -> PDS, the way goat and the reference clients log in. The app
    password is only ever sent to that PDS (or to CONSENTVID_SERVICE, an
    explicit override)."""
    from consentvid.identity import resolve_did, resolve_identity

    identifier = identifier.strip().removeprefix("@")
    if os.environ.get("CONSENTVID_SERVICE"):
        client = _new_client()
        _info(f"Signing in to {_service_url()} (CONSENTVID_SERVICE) ...")
        session = _create_session(client, identifier, password)
    elif "@" in identifier:
        # An email address can't be resolved to a PDS.
        _warn(f"signing in with an email address: using {_DEFAULT_SERVICE} (set CONSENTVID_SERVICE for another PDS)")
        client = _new_client(_DEFAULT_SERVICE)
        session = _create_session(client, identifier, password)
    else:
        did = resolve_did(identifier)  # handle -> DID: the forward direction, proven
        ident = resolve_identity(did)
        # The back-link: the DID document must claim this handle. Together
        # that is the handle spec's bidirectional check; a second lookup of
        # the same handle (verified_handle) would add only a failure mode.
        if not identifier.startswith("did:") and getattr(ident, "claimed_handle", None) != identifier.lower():
            raise ConfigError(
                "handle doesn't verify against its DID document; log in with your DID or set CONSENTVID_SERVICE"
            )
        client = _new_client(ident.pds)
        _info(f"Signing in to {ident.pds} ...")
        session = _create_session(client, did, password)
    _set_me(client, session.did, session.handle)
    _check_session_scope(client, warn=True)
    moved_to = _check_session_state(client, session)
    if moved_to:
        _end_cached_session()  # the session just created on the wrong PDS
        SESSION_PATH.unlink(missing_ok=True)
        raise ConfigError(
            f"you signed in to {_session_pds(client)}, but your DID document names {_safe(moved_to)} as your PDS; "
            "log in with your handle or DID (without CONSENTVID_SERVICE) so ConsentVid finds the right one"
        )
    return client


def _create_session(client: Client, identifier: str, password: str):
    """createSession, with the 2FA refusal explained."""
    try:
        return client._get_and_set_session(identifier, password)
    except AtProtocolError as e:
        if _xrpc_error_name(e) == "AuthFactorTokenRequired":
            raise ConfigError(
                "your account requires an email code for password logins; use an app password instead "
                "(https://bsky.app/settings/app-passwords)"
            ) from e
        raise


def _session_pds(client) -> str | None:
    """The PDS this session talks to (the SDK moves the client to the PDS
    named in createSession's didDoc)."""
    pds = getattr(getattr(client, "_session", None), "pds_endpoint", None)
    if isinstance(pds, str) and pds:
        return pds
    base = getattr(client, "_base_url", None)
    return base if isinstance(base, str) else None


def _host(url) -> str | None:
    from urllib.parse import urlsplit

    try:
        return (urlsplit(url).hostname or "").lower().rstrip(".") or None
    except (ValueError, TypeError):
        return None


def _check_session_state(client, info) -> str | None:
    """Refuse a session whose account is not active (getSession /
    createSession report active=false: deactivated, e.g. left behind after a
    PDS migration, taken down or suspended), and compare the session's PDS
    with the one the DID document names, as the OAuth spec requires of a
    token's PDS. Returns the DID document's PDS when they differ, else None.
    A resolution failure is reported, never taken for a mismatch."""
    from consentvid.identity import resolve_identity

    pds = _session_pds(client) or "your PDS"
    if getattr(info, "active", None) is False:
        status = getattr(info, "status", None)
        _end_cached_session()
        SESSION_PATH.unlink(missing_ok=True)
        raise ConfigError(
            f"your account on {_safe(pds)} is {_safe(status or 'inactive')}; "
            "if you migrated PDS, run `consentvid login` again"
        )
    did = getattr(info, "did", None)
    try:
        doc_pds = resolve_identity(did).pds
    except ConsentVidError:
        raise
    except Exception as e:
        raise ConsentVidError(
            f"could not resolve {did} to check which PDS hosts your account: {type(e).__name__}: {_safe(e)}"
        ) from e
    here = _session_pds(client)
    if here is not None and _host(doc_pds) != _host(here):
        return doc_pds
    return None


_MAIN_PASSWORD_SCOPE = "com.atproto.access"


_PRIVILEGED_SCOPE = "com.atproto.appPassPrivileged"


_TAKENDOWN_SCOPE = "com.atproto.takendown"


def _session_scope(client) -> str | None:
    try:
        scope = client._session.access_jwt_payload.scope
    except Exception:  # noqa: BLE001 — no session, or a token we can't decode
        return None
    return scope if isinstance(scope, str) else None


def _check_session_scope(client, *, warn: bool) -> None:
    """The reference PDS marks what a session's credential was in the access
    token's scope. A taken-down account is refused; with ``warn``, a session
    from the MAIN password (or a privileged app password) is flagged. Other
    PDS implementations may use other scopes: those pass silently."""
    scope = _session_scope(client)
    if scope == _TAKENDOWN_SCOPE:
        with contextlib.suppress(Exception):  # best effort
            client.com.atproto.server.delete_session(
                headers=client._get_refresh_auth_headers(), ignore_session_check=True
            )
        SESSION_PATH.unlink(missing_ok=True)
        raise ConfigError("this account is taken down")
    if not warn:
        return
    if scope == _MAIN_PASSWORD_SCOPE:
        _warn(
            "that looks like your MAIN account password: ConsentVid has stored a full-access session. "
            "Create an app password at https://bsky.app/settings/app-passwords, then run "
            "`consentvid logout` and `consentvid login` with it."
        )
    elif scope == _PRIVILEGED_SCOPE:
        _warn("this is a privileged app password; ConsentVid only needs a normal (non-privileged) one")


_AUTH_ERRORS = frozenset({"ExpiredToken", "InvalidToken", "AuthenticationRequired", "AuthMissing"})


def _definite_auth_failure(e: BaseException) -> bool:
    """The cached session is dead (as opposed to the network or the PDS
    having trouble, which must not burn a rate-limited createSession)."""
    from atproto_client.exceptions import LoginRequiredError

    if isinstance(e, LoginRequiredError):
        return True
    status = getattr(getattr(e, "response", None), "status_code", None)
    content = getattr(getattr(e, "response", None), "content", None)
    return status in (400, 401) and getattr(content, "error", None) in _AUTH_ERRORS


def get_client() -> Client:
    """An authenticated client: cached session, else credentials from env.
    Only a definitely dead session falls back to the credentials; network
    and server errors are reported as such."""
    client = None
    if SESSION_PATH.exists():
        client = _new_client()
        try:
            client.login(session_string=SESSION_PATH.read_text().strip(), fetch_bsky_profile=False)
        except Exception:  # noqa: BLE001 — unreadable session file: as good as none
            client = None
    if client is not None:
        try:
            info = client.com.atproto.server.get_session()  # refreshes an expired access token
        except Exception as e:
            if not _definite_auth_failure(e):
                if isinstance(e, AtProtocolError):
                    raise ConsentVidError(f"could not check the cached session: {_xrpc_message(e)}") from e
                raise ConsentVidError(f"could not check the cached session: {type(e).__name__}: {_safe(e)}") from e
        else:
            _set_me(client, info.did, info.handle)
            _check_session_scope(client, warn=False)
            # Before anything is uploaded or written: a session on a PDS the
            # account has left (or a deactivated account) must not be used.
            moved_to = _check_session_state(client, info)
            if not moved_to:
                return client
            _end_cached_session()  # the old PDS's session: don't leave it live
            SESSION_PATH.unlink(missing_ok=True)
            _warn(f"your account moved to {_safe(moved_to)}; signing in again")
    handle = os.environ.get("CONSENTVID_HANDLE")
    pw = os.environ.get("CONSENTVID_APP_PASSWORD")
    if not handle or not pw:
        raise ConfigError(
            "not logged in. Run `consentvid login` (use an app password from "
            "https://bsky.app/settings/app-passwords, never your main password)."
        )
    return _session_client(handle, pw)


def _list_all(client: Client, did: str, collection: str) -> list:
    """Bounded listRecords pagination (see identity.list_all)."""
    from consentvid.identity import list_all

    return list_all(client, did, collection)


class _Rec:
    """A listed record with its collection and internal view (versions.py)."""

    __slots__ = ("cid", "nsid", "raw", "uri", "view")

    def __init__(self, uri, cid, nsid, raw, did=None):
        self.uri, self.cid, self.nsid, self.raw = uri, cid, nsid, raw
        try:
            self.view = versions.view(nsid, raw, did) if isinstance(raw, dict) else {}
        except Exception:  # noqa: BLE001 — malformed: callers validate raw
            self.view = {}

    @property
    def rkey(self) -> str:
        return str(self.uri).rsplit("/", 1)[-1]


def _list_records(client: Client, did: str, nsids) -> list[_Rec]:
    """Every record in the given collections (both record versions)."""
    return [
        _Rec(r.uri, str(r.cid), nsid, to_dict(r.value), did) for nsid in nsids for r in _list_all(client, did, nsid)
    ]


def _check_account(did: str, consent: dict) -> None:
    """Refuse to write a consent the account's own signals contradict: a
    bot account, or training while its AI-usage preference denies it
    (consentvid.signals). A failed lookup refuses too: fail closed."""
    from consentvid import signals

    try:
        account = signals.account_signals(did, fresh=True)
    except Exception as e:
        raise ConsentVidError(
            f"could not check your account's bot label and AI-usage preferences ({type(e).__name__}: {_safe(e)}); "
            "nothing was written, re-run"
        ) from e
    why = account.conflicts(consent)
    if why:
        hint = (
            " Remove the 'bot' self-label from your profile if this is a person's account."
            if account.bot
            else " Change that preference (or drop --purpose training) first."
        )
        raise ConsentVidError(f"not writing this consent: {why}.{hint}")


def _validate_flag(override: bool | None) -> bool | None:
    """Value for createRecord's `validate`. None = the PDS's default
    ("optimistic": validate lexicons it knows, accept others), which is the
    right setting for third-party lexicons; True forces strict validation,
    which fails on any reference-implementation PDS today: it validates only
    against its bundled lexicons and answers 'Unknown lexicon type'."""
    if override is not None:
        return override
    env = os.environ.get("CONSENTVID_VALIDATE", "").lower()
    return True if env in ("1", "true", "yes") else None


def _check_before_write(nsid: str, record: dict, did: str, rkey: str | None = None) -> None:
    """Validate before writing. ``rkey``: the key being written, or None when
    the PDS assigns it."""
    errors = validate_in_repo(nsid, record, did, rkey=rkey) + write_policy_errors(nsid, record)
    if errors:
        raise ConsentVidError("record failed validation:\n  - " + "\n  - ".join(_with_char_counts(errors, record)))


def _with_char_counts(errors: list[str], record: dict) -> list[str]:
    """Lexicon string limits are UTF-8 bytes; say how many characters that
    is (a CJK character is 3 bytes)."""
    out = []
    for e in errors:
        m = re.match(r"(\w+): (\d+) bytes exceeds maxLength (\d+)$", e)
        value = record.get(m.group(1)) if m else None
        if isinstance(value, str):
            e = f"{e} ({len(value)} characters; the limit is in UTF-8 bytes)"
        out.append(e)
    return out


def _xrpc_error_name(e: BaseException) -> str:
    content = getattr(getattr(e, "response", None), "content", None)
    return getattr(content, "error", None) or ""


def _get_record_or_none(client: Client, did: str, collection: str, rkey: str):
    """getRecord, or None if the record doesn't exist."""
    try:
        return client.com.atproto.repo.get_record({"repo": did, "collection": collection, "rkey": rkey})
    except Exception as e:
        if _xrpc_error_name(e) == "RecordNotFound" or "RecordNotFound" in str(e):
            return None
        raise


def _rate_limited(e: BaseException) -> bool:
    return getattr(getattr(e, "response", None), "status_code", None) == 429


def _rate_limit_error(e: BaseException) -> RateLimited:
    from consentvid.identity import rate_limit_reset

    reset = rate_limit_reset(e)
    until = (
        f"until {datetime.fromtimestamp(reset).astimezone().strftime('%Y-%m-%d %H:%M %Z')}"
        if reset
        else "for now"
    )
    return RateLimited(
        f"rate limited by your PDS {until}; re-run the same command (the uploaded bytes are kept)",
        reset=reset,
    )


def _note_validation(*results) -> None:
    """Show the PDS's validationStatus ('valid' / 'unknown') when it gives one."""
    for r in results:
        status = getattr(r, "validation_status", None)
        if isinstance(status, str):
            _info(f"  PDS validation: {_safe(status)}")


def _write_params(did, collection, record, validate, rkey=None) -> dict:
    params = {"repo": did, "collection": collection, "record": record}
    if rkey:
        params["rkey"] = rkey
    v = _validate_flag(validate)
    if v is not None:
        params["validate"] = v
    return params


def _parse_expiry(value: str | None) -> str | None:
    """Accept an atproto datetime, a date (midnight UTC) or a duration like
    30d / 12w / 2y. Must be in the future."""
    if not value:
        return None
    now = datetime.now(UTC)
    # At most 6 digits: int() refuses huge digit strings, and a duration
    # past year 9999 overflows datetime; both are usage errors.
    m = re.fullmatch(r"(\d{1,6})([dwy])", value.strip())
    if m:
        n, unit = int(m.group(1)), m.group(2)
        try:
            dt = now + timedelta(days=n * {"d": 1, "w": 7, "y": 365}[unit])
        except (OverflowError, ValueError):
            raise UsageError("expiry is too far in the future", param_hint="--expires-at") from None
    else:
        dt = parse_dt(value)
        if dt is None:
            try:
                dt = datetime.combine(date.fromisoformat(value), datetime.min.time(), UTC)
            except ValueError:
                raise UsageError(
                    "use an ISO datetime with timezone (2027-01-01T00:00:00Z), a date "
                    "(2027-01-01) or a duration (90d, 12w, 2y)",
                    param_hint="--expires-at",
                ) from None
    if dt <= now:
        raise UsageError("expiry must be in the future", param_hint="--expires-at")
    return format_dt(dt)


def _require_attestation(attest: bool) -> None:
    if not attest:
        raise UsageError(
            "consent requires --attest-authorship: you affirm (signed by your key) that "
            "you recorded this video yourself or otherwise hold the right to consent. "
            "Consenting on behalf of someone else's video (e.g. a YouTube re-upload) is "
            "unlawful. If you hold a licence rather than having filmed it, also pass "
            "--rights-basis licensed."
        )


def _default_storage() -> str:
    from consentvid import storage

    env = os.environ.get("CONSENTVID_STORAGE")
    if env:
        return env
    return "r2" if storage.configured("r2") else "local"


def _prepare_bytes(path: Path, kind: str, keep_metadata: bool, workdir: Path, pointer_given: bool):
    """Strip identifying metadata unless told not to. Returns
    (path_to_publish, probe_or_None, content_hash); the record's contentHash
    is the hash of exactly the bytes at the returned path.

    Every kind is sanitised (ffprobe can't see every vendor box or in-band SEI,
    so its tags never decide), to a fixed point: sanitising the result again
    changes nothing. Then:

    * uploads publish the clean copy from the private workdir;
    * if the file already IS that fixed point, it is used as is (so re-running
      on a clean copy is accepted);
    * otherwise 'local' commits to a clean copy written next to the original,
      and pointer kinds (url, or --storage-value) are refused with a clean copy
      to host instead, because the bytes behind the pointer still carry the
      metadata.

    ffmpeg is required unless --keep-metadata."""
    from consentvid import media, storage

    uploading = (kind in storage.UPLOAD_KINDS or kind == PDS_KIND) and not pointer_given
    probe = media.probe(path)
    if keep_metadata:
        if probe is None:
            _warn("ffprobe not found: can't read duration/size or check for metadata (brew install ffmpeg)")
        elif probe.needs_sanitising:
            _warn("publishing WITH identifying metadata: " + ", ".join(_safe(f) for f in probe.listed()))
        if uploading:
            # Upload exactly the bytes that were hashed: a private copy, not
            # the original path read again later (R2C-06d).
            copy = Path(workdir) / f"original{path.suffix.lower()}"
            shutil.copyfile(path, copy)
            return copy, probe, hash_file(copy)
        return path, probe, hash_file(path)
    if probe is None:  # (sanitise() also refuses without ffmpeg)
        raise ConfigError(
            "ffmpeg is required to strip identifying metadata (GPS, device, serials) before "
            "publishing; install it (brew install ffmpeg) or pass --keep-metadata"
        )
    _info("Stripping identifying metadata (lossless, no re-encode):")
    for found in probe.listed(limit=12):
        _info(f"  - {_safe(found)}")
    clean, clean_probe, clean_hash = _sanitise_to_fixed_point(path, workdir)
    if uploading:
        return clean, clean_probe, clean_hash
    if clean_hash == hash_file(path):
        return path, clean_probe, clean_hash  # already clean: the file itself
    out = path.with_name(f"{path.stem}.clean{path.suffix}")
    media.publish_file(clean, out)
    if pointer_given or kind != "local":
        raise ConsentVidError(
            f"{path.name} contains metadata that sanitising removes, so the bytes at "
            f"--storage-value would too. A clean copy was written to {out}: host that file "
            "instead and re-run on it with its pointer, drop --storage-value to let consentvid "
            "upload it, or use --keep-metadata."
        )
    # Kept by the contributor: the clean copy lives next to the original.
    _info(f"  -> clean copy: {out}  (the record commits to this file's hash)")
    return out, clean_probe, clean_hash


# Remuxing a remux can still shift a few bytes (edit lists, Matroska timing);
# real files settle by the 2nd or 3rd pass. One spare pass, then fail closed.
_SANITISE_PASSES = 4


def _sanitise_to_fixed_point(src: Path, workdir: Path):
    """Sanitise repeatedly until a pass no longer changes the bytes. Returns
    (path, probe, hash) of that fixed point, in ``workdir``. Fails closed if
    no fixed point is reached within _SANITISE_PASSES passes."""
    from consentvid import media

    prev, cur = hash_file(src), src
    for i in range(1, _SANITISE_PASSES + 1):
        out = Path(workdir) / f"pass{i}{src.suffix.lower()}"
        result = media.sanitise(cur, out)
        h = result.content_hash or hash_file(out)
        if h == prev:
            return out, result, h
        prev, cur = h, out
    raise ConsentVidError(
        f"stripping metadata from {src.name} did not converge after {_SANITISE_PASSES} passes; "
        "refusing to publish bytes that may still carry it (re-encode the video, or use --keep-metadata)"
    )


_POST_VIDEO_SUFFIXES = (".mp4", ".mov", ".webm", ".mkv", ".avi", ".ts", ".mpg", ".3gp")


_POST_REFUSAL_ADVICE = (
    "A post's bytes can't be stripped without changing what the post holds: delete the post and post a "
    "stripped copy, contribute the file itself instead (consentvid contribute FILE strips it first), or "
    "pass --keep-metadata to include it anyway."
)


def _check_post_video_is_stripped(
    blob_path: Path, mime: str | None, content_hash: str, workdir: Path, probe=None
) -> None:
    """Refuse a post video that carries identifying data ffprobe's tag list
    doesn't show (C-02): GPS or serials in vendor boxes, user-data SEI in
    the frames, extra tracks, and anything else that could hold hidden
    bytes. When in doubt it refuses: a false refusal of an unusual file is
    acceptable, hidden data is not.

    A remux always changes container bytes, so "stripping would change the
    bytes" can't be the test: every real post (Bluesky's own ffmpeg
    transcodes) would fail it. Instead, for MP4/MOV with H.264, HEVC or AV1
    video the bytes are checked for what they hold:

    * the box tree outside mdat holds only the standard structural boxes
      ffmpeg writes, each parsed field by field, once per parent
      (``_isobmff_findings``), and every mdat byte belongs to a sample of a
      track (by the sample tables ffmpeg reads);
    * the first video stream's NAL units are all of the types stripping
      keeps, plus SEI from an allowlist of payload types that carry only
      numeric fields (timing, recovery points, HDR levels), each within a
      size cap and read by ffmpeg's own parser to its last bit, and the
      x264/x265 encoder-settings strings; or, for AV1, no OBU that
      stripping would drop (metadata, padding).

    Any other container or codec (rare: Bluesky stores its own MP4
    transcodes) falls back to the old conservative rule: the bytes must
    already be stripping's fixed point. ``blob_path`` is renamed in
    ``workdir`` to the suffix of its MIME type (ffmpeg picks the muxer from
    the name, and stripping refuses a container that doesn't match it)."""
    from consentvid import media
    from consentvid.records import mime_for, same_container

    suffix = next((s for s in _POST_VIDEO_SUFFIXES if same_container(mime_for(s), mime)), ".mp4")
    named = Path(workdir) / f"post{suffix}"
    os.replace(blob_path, named)
    probe = probe if probe is not None else media.probe(named)
    codec = (probe.video_codecs or [""])[0] if probe else ""
    if probe and probe.format_name in ("mov", "mp4") and codec in _POST_STREAM_CHECKS:
        media._check_codecs(named, probe)  # audio codecs whose headers carry free text; Dolby Vision
        findings = _isobmff_findings(named)
        if not findings:
            media._check_aac_configs(named)
            findings = _POST_STREAM_CHECKS[codec](named, probe.format_name, Path(workdir))
        if findings:
            raise ConsentVidError(
                "this post's video carries data that ffprobe doesn't list as tags and that could identify "
                "you or your device: " + "; ".join(_safe(f) for f in findings[:6]) + ". " + _POST_REFUSAL_ADVICE
            )
        return
    _, _, clean_hash = _sanitise_to_fixed_point(named, workdir)
    if clean_hash != content_hash:
        what = f"{probe.format_name or 'unknown'} container, {codec or 'unknown'} video" if probe else "this file"
        raise ConsentVidError(
            f"this post's video ({_safe(what)}) can't be checked for metadata ffprobe doesn't list (GPS or "
            "serials in vendor boxes or in-band data): only MP4/MOV with H.264, HEVC or AV1 video can, and "
            "stripping would change its bytes. " + _POST_REFUSAL_ADVICE
        )


# ------------------------------------------ C-02: ISO-BMFF box allowlist
#
# A post's bytes can't be stripped, so they are checked for what they hold.
# Every box outside mdat is on an allowlist and is parsed field by field:
# fixed sizes, reserved and pre-defined fields as the writers set them,
# configuration records parsed to their last byte, tables exactly their
# declared size and consistent with each other, and at most one of each box
# per parent (ffmpeg reads only the first of a duplicate, so a second copy is
# invisible to it and to everything it feeds: R2C-01). What remains are the
# numeric fields every file has (sizes, durations, time scales, rates), and
# free text only where it is pinned to fixed strings (handler, compressor
# and encoder names).


class _BadBox(Exception):
    pass


def _boxes(buf, start: int, end: int):
    """(type, body_start, body_end) of each box in buf[start:end]; the boxes
    must tile the range exactly."""
    import struct

    pos = start
    while pos < end:
        if pos + 8 > end:
            raise _BadBox("truncated box header")
        size, kind = struct.unpack(">I4s", buf[pos : pos + 8])
        hdr = 8
        if size == 1:
            if pos + 16 > end:
                raise _BadBox("truncated box header")
            size, hdr = struct.unpack(">Q", buf[pos + 8 : pos + 16])[0], 16
        elif size == 0:
            size = end - pos
        if size < hdr or pos + size > end:
            raise _BadBox(f"box {_box_name(kind)} overruns its parent")
        yield kind, pos + hdr, pos + size
        pos += size


def _box_name(kind: bytes) -> str:
    return kind.decode("latin-1") if all(32 <= b < 127 or b == 0xA9 for b in kind) else kind.hex()


# Children each box may have; anything else is refused (vendor udta boxes
# such as ©xyz/©mak/CAME/GPS, meta keys, uuid/XMP, covr, tref, ...).
_BOX_CHILDREN = {
    b"moov": {b"mvhd", b"trak", b"udta"},
    b"trak": {b"tkhd", b"edts", b"mdia"},
    b"edts": {b"elst"},
    b"mdia": {b"mdhd", b"hdlr", b"minf"},
    b"minf": {b"vmhd", b"smhd", b"hdlr", b"dinf", b"stbl"},  # hdlr here: QuickTime's data handler
    b"dinf": {b"dref"},
    b"stbl": {b"stsd", b"stts", b"ctts", b"cslg", b"stsc", b"stsz", b"stz2", b"stco", b"co64", b"stss",
              b"sdtp", b"sgpd", b"sbgp"},
}
_TOP_BOXES = {b"ftyp", b"moov", b"mdat", b"free", b"skip", b"wide"}
_MAX_TOP_BOXES = 10_000
# Boxes that hold the same table: one of each pair, once.
_SAME_TABLE = {b"stz2": b"stsz", b"co64": b"stco"}
# Table boxes: (bytes after version/flags before the entry count, bytes per entry), per version.
_TABLES = {
    b"stts": {0: (0, 8)}, b"ctts": {0: (0, 8), 1: (0, 8)}, b"stsc": {0: (0, 12)}, b"stco": {0: (0, 4)},
    b"co64": {0: (0, 8)}, b"stss": {0: (0, 4)}, b"elst": {0: (0, 12), 1: (0, 20)},
    b"sbgp": {0: (4, 8), 1: (8, 8)},
}
_MAX_EDITS = 8
_HEADER_BODY = {b"mvhd": (100, 112), b"tkhd": (84, 96), b"mdhd": (24, 36)}  # body sizes for version 0, 1
_IDENTITY_MATRIX = bytes.fromhex("00010000" "00000000" "00000000" "00000000" "00010000" "00000000"
                                 "00000000" "00000000" "40000000")
_VMHD_BODY = bytes.fromhex("00000001" "0000" "000000000000")  # flags 1, copy mode, no colour
_SMHD_BODY = bytes(8)
_CSLG_BODY = {0: 24, 1: 44}
_SELF_CONTAINED_DREF = (
    b"\0\0\0\0\0\0\0\x01" + b"\0\0\0\x0curl \0\0\0\x01",  # ISO: url, flag 1 = this file
    b"\0\0\0\0\0\0\0\x01" + b"\0\0\0\x0calis\0\0\0\x01",  # QuickTime: alis, flag 1 = this file
)
# Handler names: what ffmpeg writes, and the fixed names other tools write
# (ffmpeg keeps an input's handler_name). Never free text.
_HANDLER_NAMES = {
    b"", b"VideoHandler", b"SoundHandler", b"DataHandler",  # ffmpeg (ISO C string, QuickTime Pascal)
    b"Core Media Video", b"Core Media Audio",  # Apple AVFoundation / iOS
    b"GPAC ISO Video Handler", b"GPAC ISO Audio Handler",  # MP4Box
    b"L-SMASH Video Handler", b"L-SMASH Audio Handler",  # L-SMASH
}
_VISUAL_ENTRIES = {b"avc1": b"avcC", b"avc3": b"avcC", b"hvc1": b"hvcC", b"hev1": b"hvcC", b"av01": b"av1C"}
_AUDIO_ENTRIES = {b"mp4a": b"esds", b".mp3": b"esds", b"Opus": b"dOps"}
# Optional children of sample entries, and their exact body sizes (None: parsed).
_VISUAL_CHILDREN = {b"btrt": 12, b"pasp": 8, b"colr": None, b"fiel": 2, b"clap": 32, b"mdcv": 24, b"clli": 4}
_AUDIO_CHILDREN = {b"btrt": 12, b"chan": None}
# Sample-group descriptions: their exact entry size.
_GROUPINGS = {b"roll": 2, b"prol": 2, b"sync": 1, b"rap ": 1}
# Compressor names ffmpeg writes: "Lavc62.11.100 h264_nvenc"; with +bitexact
# "Lavc libx264"; or none. Only the names of ffmpeg's own H.264/HEVC/AV1
# encoders: a free-form name could carry a serial.
_ENCODERS = (
    rb"lib(?:x264|x264rgb|openh264|x265|kvazaar|aom-av1|svtav1|rav1e)"
    rb"|(?:h264|hevc|av1)_(?:amf|d3d12va|mf|nvenc|omx|qsv|v4l2m2m|vaapi|videotoolbox|vulkan|mediacodec|rkmpp|oh)"
)
_LAVC = re.compile(rb"(?:Lavc(?:\d{1,3}\.\d{1,3}\.\d{1,3})? (?:" + _ENCODERS + rb"))?")
_LAVF = re.compile(rb"Lavf\d{1,3}\.\d{1,3}\.\d{1,3}")
_BRANDS = {
    b"isom", b"iso2", b"iso3", b"iso4", b"iso5", b"iso6", b"iso7", b"iso8", b"iso9", b"mp41", b"mp42", b"mp71",
    b"avc1", b"hvc1", b"hev1", b"av01", b"M4V ", b"M4A ", b"qt  ", b"3gp4", b"3gp5", b"3gp6", b"3g2a", b"dash",
    b"msnv", b"cmfc",
}
_MINOR_VERSIONS = {0, 1, 0x100, 0x200}
# MPEG-4 objectTypeIndication values of the audio codecs accepted (AAC, MP3).
_AUDIO_OTI = {0x40, 0x66, 0x67, 0x68, 0x69, 0x6B}
_MAX_AUDIO_CONFIG = 16  # an AudioSpecificConfig without a PCE (refused) is a few bytes
_MAX_MOOV = 64 << 20
# Sample and chunk counts are capped (and a uniform sample size must fit in
# mdat), so a crafted table can't make the check build huge lists (R2C-06f):
# a 3-hour 60 fps video has 650 000 frames.
_MAX_SAMPLES = 5_000_000
_MAX_CHUNKS = 1_000_000


def _isobmff_findings(path: Path) -> list[str]:
    """What an MP4/MOV holds beyond the standard structure ffmpeg writes:
    the box tree outside mdat is walked against an allowlist and parsed (see
    the comment above), and every mdat byte must belong to exactly one
    sample of a track (data between samples is invisible to every other
    check)."""
    check = _Mp4Check()
    try:
        with Path(path).open("rb") as f:
            f.seek(0, os.SEEK_END)
            size = f.tell()
            top = []
            for box in _boxes(_FileView(f, size), 0, size):
                top.append(box)
                if len(top) > _MAX_TOP_BOXES:
                    raise _BadBox("too many top-level boxes")
            mdats = [(a, b) for kind, a, b in top if kind == b"mdat"]
            check.mdat_bytes = sum(b - a for a, b in mdats)
            seen: set[bytes] = set()
            for kind, a, b in top:
                if kind not in _TOP_BOXES:
                    check.found.append(f"a top-level '{_box_name(kind)}' box")
                elif kind in (b"ftyp", b"moov") and kind in seen:
                    check.found.append(f"a second top-level '{_box_name(kind)}' box")
                elif kind in (b"free", b"skip", b"wide"):
                    if not _all_zero(f, a, b):
                        check.found.append(f"a '{_box_name(kind)}' box holding data")
                elif kind == b"ftyp":
                    f.seek(a)
                    check.ftyp(f.read(b - a))
                elif kind == b"moov":
                    if b - a > _MAX_MOOV:
                        raise _BadBox("moov box too large")
                    f.seek(a)
                    check.buf = f.read(b - a)
                    check.walk(0, len(check.buf), b"moov", "moov")
                seen.add(kind)
            if b"moov" not in seen:
                raise _BadBox("no moov box")
    except _BadBox as e:
        return [f"a malformed MP4 structure ({e})"]
    found = check.found
    if not found:
        found += _coverage_findings(mdats, check.chunks)
    return list(dict.fromkeys(found))


class _FileView:
    """Slicing a file like bytes (just what _boxes needs for headers)."""

    def __init__(self, f, size: int):
        self.f, self.size = f, size

    def __getitem__(self, s: slice) -> bytes:
        self.f.seek(s.start)
        return self.f.read(s.stop - s.start)


def _all_zero(f, a: int, b: int) -> bool:
    f.seek(a)
    while a < b:
        block = f.read(min(1 << 20, b - a))
        if not block or block.count(0) != len(block):
            return False
        a += len(block)
    return True


def _u32(buf: bytes, at: int) -> int:
    if at < 0 or at + 4 > len(buf):
        raise _BadBox("truncated box")
    return int.from_bytes(buf[at : at + 4], "big")


def _matrix_ok(m: bytes, width: int, height: int) -> bool:
    """A display matrix that only rotates or flips by quarter turns, with no
    translation or one by the picture size (phones write those)."""
    import struct

    a, b, u, c, d, v, x, y, w = struct.unpack(">9i", m)
    unit = (0x10000, -0x10000)
    if u or v or w != 0x40000000:
        return False
    if not ((a in unit and b == 0 and d in unit and c == 0) or (a == 0 and b in unit and d == 0 and c in unit)):
        return False
    return x in (0, width, height) and y in (0, width, height)


class _Mp4Check:
    """One pass over moov: ``found`` collects findings, ``chunks`` the byte
    ranges of every track's chunks."""

    def __init__(self):
        self.buf = b""
        self.found: list[str] = []
        self.chunks: list[tuple[int, int]] = []
        self.videos = 0
        self.mdat_bytes = 0

    # -- top level --

    def ftyp(self, body: bytes) -> None:
        brands = [body[i : i + 4] for i in range(8, len(body), 4)]
        if (len(body) % 4 or not 8 <= len(body) <= 64 or body[:4] not in _BRANDS
                or int.from_bytes(body[4:8], "big") not in _MINOR_VERSIONS
                or any(brand not in _BRANDS for brand in brands)):
            self.found.append("an unusual 'ftyp' box")

    # -- the tree --

    def walk(self, start: int, end: int, parent: bytes, where: str) -> None:
        """Allowlist walk of the boxes under ``parent``; one of each per
        parent (traks excepted; sample groups once per grouping type)."""
        buf, seen = self.buf, set()
        for kind, a, b in _boxes(buf, start, end):
            at = f"{where}/{_box_name(kind)}"
            key = _SAME_TABLE.get(kind, kind)
            if kind in (b"sgpd", b"sbgp"):
                key = kind + buf[a + 4 : a + 8]
            if key in seen and kind != b"trak":
                self.found.append(f"a second '{_box_name(kind)}' box in {where}")  # and still look inside it
            seen.add(key)
            if kind == b"udta" and parent == b"moov":
                self.udta(a, b)
            elif kind not in _BOX_CHILDREN[parent]:
                self.found.append(f"a '{_box_name(kind)}' box in {where}")
            elif kind == b"trak":
                self.trak(a, b)
            elif kind in _BOX_CHILDREN:
                self.walk(a, b, kind, at)
            else:
                self.leaf(kind, parent, a, b, at)

    def leaf(self, kind: bytes, parent: bytes, a: int, b: int, at: str) -> None:
        import struct

        buf, found = self.buf, self.found
        body = buf[a:b]
        version = body[0] if body else -1
        if kind not in (b"vmhd", b"tkhd") and any(body[1:4]):
            found.append(f"unusual flags in {at}")
            return
        if kind in _HEADER_BODY:
            if version not in (0, 1) or len(body) != _HEADER_BODY[kind][version]:
                raise _BadBox(f"bad {at}")
            times = struct.unpack(">II" if version == 0 else ">QQ", body[4 : 12 if version == 0 else 20])
            if any(times):
                found.append(f"a creation/modification time in {at}")
            if not self.header_ok(kind, version, body):
                found.append(f"unusual values in {at}")
        elif kind == b"vmhd":
            if body != _VMHD_BODY:
                found.append(f"unusual values in {at}")
        elif kind == b"smhd":
            if body != _SMHD_BODY:
                found.append(f"unusual values in {at}")
        elif kind in _TABLES:
            if version not in _TABLES[kind] or len(body) < 8:
                raise _BadBox(f"bad {at}")
            skip, entry = _TABLES[kind][version]
            count = _u32(buf, a + 4 + skip)
            if len(body) != 8 + skip + entry * count:
                raise _BadBox(f"{at} is not its declared size")
            if kind == b"sbgp" and (body[4:8] not in _GROUPINGS or (version == 1 and any(body[8:12]))):
                found.append(f"an unusual sample grouping in {at}")
            elif kind == b"elst":
                rates = {body[i - 4 : i] for i in range(8 + entry, len(body) + 1, entry)}
                if count > _MAX_EDITS or rates - {b"\0\x01\0\0"}:
                    found.append(f"an unusual edit list in {at}")
        elif kind == b"cslg":
            if len(body) != _CSLG_BODY.get(version, -1):
                raise _BadBox(f"bad {at}")
        elif kind == b"dref":
            if body not in _SELF_CONTAINED_DREF:
                found.append(f"a data reference other than 'this file' in {at}")
        elif kind == b"hdlr":
            self.hdlr(body, parent, at)
        elif kind in (b"stsz", b"stz2"):
            if version != 0 or len(body) < 12:
                raise _BadBox(f"bad {at}")
            count = _u32(buf, a + 8)
            if kind == b"stsz":
                want = 12 + (4 * count if _u32(buf, a + 4) == 0 else 0)
            else:
                want = 12 + (count * body[7] + 7) // 8 if body[7] in (4, 8, 16) and not any(body[4:7]) else -1
            if len(body) != want:
                raise _BadBox(f"{at} is not its declared size")
        elif kind == b"sdtp":
            if version != 0:
                raise _BadBox(f"bad {at}")  # then one flag byte per sample: checked against stsz in trak()
        elif kind == b"sgpd":
            size = _GROUPINGS.get(body[4:8])
            if version != 1 or len(body) < 16 or size is None or _u32(buf, a + 8) != size or not 0 < _u32(buf, a + 12) <= 4:
                found.append(f"an unusual sample group description in {at}")
            elif len(body) != 16 + size * _u32(buf, a + 12):
                raise _BadBox(f"{at} is not its declared size")
            elif body[4:8] == b"sync" and any(c & 0xC0 for c in body[16:]):
                found.append(f"an unusual sample group description in {at}")
        elif kind == b"stsd":
            self.stsd(a, b, at)
        else:  # pragma: no cover - every allowed leaf is handled above
            found.append(f"a '{_box_name(kind)}' box in {at}")

    @staticmethod
    def header_ok(kind: bytes, version: int, body: bytes) -> bool:
        """Reserved and fixed fields of mvhd/tkhd/mdhd (C-02 checks the
        times; R2C-01 the rest)."""
        if kind == b"mvhd":
            o = 20 if version == 0 else 32  # rate
            return (body[1:4] == b"\0\0\0" and body[o : o + 4] == b"\0\x01\0\0" and body[o + 4 : o + 6] == b"\x01\0"
                    and not any(body[o + 6 : o + 16]) and body[o + 16 : o + 52] == _IDENTITY_MATRIX
                    and not any(body[o + 52 : o + 76]))
        if kind == b"tkhd":
            flags = int.from_bytes(body[1:4], "big")
            r, o = (16, 24) if version == 0 else (24, 36)  # reserved after track_ID; reserved before layer
            width, height = _u32(body, o + 52), _u32(body, o + 56)
            return (flags <= 0xF and not any(body[r : r + 4]) and not any(body[o : o + 10]) and body[o + 10] == 0
                    and body[o + 12 : o + 14] in (b"\0\0", b"\x01\0") and not any(body[o + 14 : o + 16])
                    and _matrix_ok(body[o + 16 : o + 52], width, height))
        o = 20 if version == 0 else 32  # mdhd: language, pre_defined
        return body[1:4] == b"\0\0\0" and not body[o] & 0x80 and not any(body[o + 2 : o + 4])

    def hdlr(self, body: bytes, parent: bytes, at: str) -> None:
        if len(body) < 24 or any(body[:4]) or any(body[12:24]):
            self.found.append(f"an unusual handler box in {at}")
            return
        pre, handler, name = body[4:8], body[8:12], body[24:]
        # QuickTime writes a Pascal string, ISO a C string.
        name = name[1:] if name[:1] and name[0] == len(name) - 1 else name.removesuffix(b"\0")
        if parent == b"mdia":
            if pre not in (bytes(4), b"mhlr"):
                self.found.append(f"an unusual handler box in {at}")
                return
            if handler not in (b"vide", b"soun"):
                self.found.append(f"a '{_box_name(handler)}' track")
                return
        elif pre != b"dhlr" or handler not in (b"url ", b"alis"):  # minf: QuickTime's data handler
            self.found.append(f"an unusual handler box in {at}")
            return
        if name not in _HANDLER_NAMES:
            self.found.append(f"a custom handler name in {at}")

    # -- sample descriptions --

    def stsd(self, a: int, b: int, at: str) -> None:
        buf, found = self.buf, self.found
        if b - a < 8 or buf[a : a + 4] != bytes(4) or _u32(buf, a + 4) != 1:
            found.append(f"a track with other than one sample description ({at})")
            return
        entries = list(_boxes(buf, a + 8, b))
        if len(entries) != 1:
            raise _BadBox(f"{at} entry count does not match")
        kind, ea, eb = entries[0]
        name = _box_name(kind)
        at = f"{at}/{name}"
        e = buf[ea:eb]
        if e[:8] != b"\0\0\0\0\0\0\0\x01":
            raise _BadBox(f"bad sample entry {name}")
        if kind in _VISUAL_ENTRIES:
            if len(e) < 78:
                raise _BadBox(f"truncated sample entry {name}")
            if (any(e[8:12]) or e[12:24] not in (bytes(12), b"FFMP\0\0\x02\0\0\0\x02\0")
                    or e[28:36] != b"\0\x48\0\0\0\x48\0\0" or any(e[36:40]) or e[40:42] != b"\0\x01"
                    or e[74:78] != b"\0\x18\xff\xff"):
                found.append(f"unusual values in {at}")
            n = e[42]
            compressor = e[43:74]
            if n > 31 or not _LAVC.fullmatch(compressor[:n]) or any(compressor[n:]):
                found.append(f"a custom compressor name in {at}")
            self.entry_children(kind, ea + 78, eb, _VISUAL_ENTRIES[kind], _VISUAL_CHILDREN, at)
        elif kind in _AUDIO_ENTRIES:
            if len(e) < 28:
                raise _BadBox(f"truncated sample entry {name}")
            version = e[8:10]
            if version == b"\0\x01" and kind == b"mp4a" and len(e) >= 44:
                start, config, compression = ea + 44, b"wave", b"\xff\xfe"  # QuickTime sound description v1
            elif version == b"\0\0":
                start, config, compression = ea + 28, _AUDIO_ENTRIES[kind], b"\0\0"
            else:
                found.append(f"a QuickTime-style sound description in {at}")
                return
            if any(e[10:16]) or e[20:22] != compression or any(e[22:24]) or any(e[26:28]):
                found.append(f"unusual values in {at}")
            self.entry_children(kind, start, eb, config, _AUDIO_CHILDREN, at)
        else:
            found.append(f"a '{name}' sample entry in {at.rsplit('/', 1)[0]}")

    def entry_children(self, entry: bytes, start: int, end: int, config: bytes, optional: dict, at: str) -> None:
        buf, found = self.buf, self.found
        seen: list[bytes] = []
        for child, a, b in _boxes(buf, start, end):
            name = f"{at}/{_box_name(child)}"
            if child in seen:
                found.append(f"a second '{_box_name(child)}' box in {at}")
                continue
            seen.append(child)
            body = buf[a:b]
            if child == config:
                found += _config_findings(entry, child, body, name)
            elif child not in optional:
                found.append(f"a '{_box_name(child)}' box in {at}")
            elif optional[child] is not None:
                if len(body) != optional[child]:
                    found.append(f"an unusual '{_box_name(child)}' box in {at}")
            elif child == b"colr":
                kind = body[:4]
                if kind in (b"prof", b"rICC"):
                    found.append(f"an ICC colour profile in {name} (free-text description, copyright and device tags)")
                elif not ((kind == b"nclx" and len(body) == 11 and not body[10] & 0x7F)
                          or (kind == b"nclc" and len(body) == 10)):
                    found.append(f"an unusual colour box in {at}")
            elif child == b"chan" and (len(body) != 16 or any(body[:4]) or any(body[12:16])):
                found.append(f"an unusual channel layout box in {at}")
        if config not in seen:
            found.append(f"no '{_box_name(config)}' configuration in {at}")

    # -- moov/udta --

    def udta(self, a: int, b: int) -> None:
        """ffmpeg's udta holds meta -> hdlr 'mdir' + ilst with at most the
        muxer's own ©too "Lavf..." string (ISO), or a ©swr "Lavf..." string
        (QuickTime). Nothing else (©xyz, ©mak, vendor boxes, meta keys) is
        accepted."""
        buf, found = self.buf, self.found
        seen: set[bytes] = set()
        for kind, ma, mb in _boxes(buf, a, b):
            if kind in seen:
                found.append(f"a second '{_box_name(kind)}' box in moov/udta")
                continue
            seen.add(kind)
            if kind == b"\xa9swr":
                body = buf[ma:mb]
                if (len(body) < 4 or int.from_bytes(body[:2], "big") != len(body) - 4
                        or body[2:4] not in (b"\x55\xc4", b"\x7f\xff", b"\0\0") or not _LAVF.fullmatch(body[4:])):
                    found.append("a '©swr' box in moov/udta")
                continue
            if kind != b"meta" or buf[ma : ma + 4] != bytes(4):
                found.append(f"a '{_box_name(kind)}' box in moov/udta")
                continue
            children: set[bytes] = set()
            for child, ca, cb in _boxes(buf, ma + 4, mb):
                body = buf[ca:cb]
                if child in children:
                    found.append(f"a second '{_box_name(child)}' box in moov/udta/meta")
                    continue
                children.add(child)
                if child == b"hdlr":
                    if (len(body) < 24 or any(body[:8]) or body[8:12] != b"mdir"
                            or body[12:24] not in (bytes(12), b"appl" + bytes(8)) or body[24:].strip(b"\0")):
                        found.append("an unusual handler box in moov/udta/meta")
                elif child == b"ilst":
                    items = list(_boxes(buf, ca, cb))
                    for item, ia, ib in items:
                        data = list(_boxes(buf, ia, ib))
                        value = buf[data[0][1] : data[0][2]] if len(data) == 1 and data[0][0] == b"data" else b""
                        if (item != b"\xa9too" or len(items) != 1 or value[:8] != b"\0\0\0\x01\0\0\0\0"
                                or not _LAVF.fullmatch(value[8:])):
                            found.append(f"a '{_box_name(item)}' metadata item in moov/udta/meta/ilst")
                else:
                    found.append(f"a '{_box_name(child)}' box in moov/udta/meta")

    # -- one track --

    def trak(self, a: int, b: int) -> None:
        """One track: its boxes (allowlist walk), its kind (one video track,
        any audio tracks), the consistency of its sample tables and the byte
        ranges of its chunks in the file. Each table is read from its FIRST
        copy, the one ffmpeg reads (a second one is refused anyway)."""
        import struct

        buf = self.buf
        before = len(self.found)
        self.walk(a, b, b"trak", "moov/trak")
        if len(self.found) > before:
            return
        t: dict[bytes, tuple[int, int]] = {}
        kinds: dict[bytes, bytes] = {}

        def collect(start: int, end: int, parent: bytes) -> None:
            for kind, ka, kb in _boxes(buf, start, end):
                if kind in (b"mdia", b"minf", b"stbl"):
                    collect(ka, kb, kind)
                elif kind in (b"sgpd", b"sbgp"):
                    t.setdefault(kind + buf[ka + 4 : ka + 8], (ka, kb))
                elif kind != b"hdlr" or parent == b"mdia":
                    key = _SAME_TABLE.get(kind, kind)
                    if key not in t:
                        t[key], kinds[key] = (ka, kb), kind

        collect(a, b, b"trak")
        for need in (b"hdlr", b"stsd", b"stts", b"stsc", b"stsz", b"stco"):
            if need not in t:
                raise _BadBox(f"a track without '{_box_name(need)}'")
        handler = buf[t[b"hdlr"][0] + 8 : t[b"hdlr"][0] + 12]
        entry = buf[t[b"stsd"][0] + 12 : t[b"stsd"][0] + 16]
        if (handler == b"vide") != (entry in _VISUAL_ENTRIES):
            self.found.append(f"a '{_box_name(handler)}' track holding '{_box_name(entry)}' samples")
            return
        if handler == b"vide":
            self.videos += 1
            if self.videos > 1:
                self.found.append("a second video track")
        count, uniform, sizes = _sample_sizes(buf, kinds[b"stsz"], t[b"stsz"], self.mdat_bytes)

        def entries(kind: bytes, fmt: str):
            ka, kb = t[kind]
            skip = 4 if kind[:4] == b"sbgp" else 0
            if kind[:4] == b"sbgp" and buf[ka] == 1:
                skip = 8
            return struct.iter_unpack(fmt, buf[ka + 8 + skip : kb])

        def disagree(what: str):
            raise _BadBox(f"the sample tables disagree ({what})")

        if sum(n for n, _ in entries(b"stts", ">II")) != count:
            disagree("stts")
        if b"ctts" in t and sum(n for n, _ in entries(b"ctts", ">II")) != count:
            disagree("ctts")
        if b"stss" in t:
            last = 0
            for (n,) in entries(b"stss", ">I"):
                if not last < n <= count:
                    disagree("stss")
                last = n
        if b"sdtp" in t and t[b"sdtp"][1] - t[b"sdtp"][0] != 4 + count:
            disagree("sdtp")
        for key in [k for k in t if k[:4] == b"sbgp"]:
            group = t.get(b"sgpd" + key[4:])
            groups = _u32(buf, group[0] + 12) if group else 0
            total = 0
            for n, index in entries(key, ">II"):
                total += n
                if index > groups:
                    disagree("sbgp")
            if total > count:
                disagree("sbgp")
        ca, cb = t[b"stco"]
        wide = kinds[b"stco"] == b"co64"
        nchunks = _u32(buf, ca + 4)
        if nchunks > count or len(self.chunks) + nchunks > _MAX_CHUNKS:
            raise _BadBox("too many chunks")
        offsets = struct.iter_unpack(">Q" if wide else ">I", buf[ca + 8 : cb])
        if _u32(buf, t[b"stsc"][0] + 4) > nchunks:
            disagree("stsc")
        runs = list(entries(b"stsc", ">III"))
        if (runs and runs[0][0] != 1) or any(
            not 0 < first <= nchunks or per < 1 or desc != 1 or (i and first <= runs[i - 1][0])
            for i, (first, per, desc) in enumerate(runs)
        ):
            disagree("stsc")
        sample, run, per_chunk = 0, 0, 0
        for chunk, (chunk_offset,) in enumerate(offsets, start=1):
            while run < len(runs) and runs[run][0] <= chunk:
                per_chunk = runs[run][1]
                run += 1
            if sample + per_chunk > count:
                disagree("stsc")
            length = uniform * per_chunk if sizes is None else sum(sizes[sample : sample + per_chunk])
            sample += per_chunk
            if length:
                self.chunks.append((chunk_offset, chunk_offset + length))
        if sample != count:
            disagree("stsc")


def _sample_sizes(buf: bytes, kind: bytes, box: tuple[int, int], mdat_bytes: int):
    """(count, uniform size, per-sample sizes or None) from stsz/stz2, in a
    compact array; capped (R2C-06f)."""
    import struct
    import sys
    from array import array

    a, b = box
    count = _u32(buf, a + 8)
    if count > _MAX_SAMPLES:
        raise _BadBox("too many samples")
    if kind == b"stsz":
        uniform = _u32(buf, a + 4)
        if uniform:
            if uniform * count > mdat_bytes:
                raise _BadBox("the sample sizes exceed mdat")
            return count, uniform, None
        sizes = array("L" if array("I").itemsize < 4 else "I")
        if sizes.itemsize == 4:
            sizes.frombytes(buf[a + 12 : b])
            if sys.byteorder == "little":
                sizes.byteswap()
        else:
            sizes.extend(n for (n,) in struct.iter_unpack(">I", buf[a + 12 : b]))
        return count, 0, sizes
    bits, raw = buf[a + 7], buf[a + 12 : b]
    if bits == 8:
        return count, 0, array("B", raw[:count])
    if bits == 16:
        return count, 0, array("H", (n for (n,) in struct.iter_unpack(">H", raw[: 2 * count])))
    return count, 0, array("B", ((raw[i // 2] >> (4 if i % 2 == 0 else 0)) & 0xF for i in range(count)))


def _coverage_findings(mdats: list[tuple[int, int]], chunks: list[tuple[int, int]]) -> list[str]:
    """Every mdat byte must belong to exactly one chunk of a track: bytes
    between samples are read by nothing else this check runs."""
    chunks = sorted(chunks)
    stray = 0
    i = 0
    for a, b in sorted(mdats):
        cursor = a
        while i < len(chunks) and chunks[i][0] < b:
            ca, cb = chunks[i]
            if ca < cursor or cb > b:
                return ["track samples that overlap or lie outside mdat"]
            stray += ca - cursor
            cursor = cb
            i += 1
        stray += b - cursor
    if i != len(chunks):
        return ["track samples that lie outside mdat"]
    return [f"{stray} byte(s) in mdat that belong to no track"] if stray else []


# --------------------------------- C-02: codec configuration records, parsed


def _config_findings(entry: bytes, kind: bytes, body: bytes, at: str) -> list[str]:
    """A sample entry's codec configuration, parsed to its last byte: no
    trailing bytes (h264_mp4toannexb passes only the SPS/PPS on, so bytes
    after them would be read by nothing: R2C-01)."""
    try:
        if kind == b"avcC":
            return _avcc_findings(body, at)
        if kind == b"hvcC":
            return _hvcc_findings(body, at)
        if kind == b"av1C":
            return _av1c_findings(body, at)
        if kind == b"esds":
            return _esds_findings(body, at)
        if kind == b"dOps":
            n, family = body[1:2], body[10:11]
            if not n or not family or body[0] != 0 or len(body) != (11 if family[0] == 0 else 13 + n[0]):
                return [f"an unusual Opus configuration in {at}"]
            return []
        if kind == b"wave":
            return _wave_findings(entry, body, at)
    except (IndexError, _BadBox):
        pass
    return [f"a malformed '{_box_name(kind)}' configuration in {at}"]


def _nal_arrays(cfg: bytes, i: int, count: int, want: int, hevc: bool) -> int:
    for _ in range(count):
        n = int.from_bytes(cfg[i : i + 2], "big")
        nal = cfg[i + 2 : i + 2 + n]
        if i + 2 > len(cfg) or len(nal) != n or n < 2:
            raise _BadBox("truncated parameter set")
        kind = (nal[0] >> 1) & 0x3F if hevc else nal[0] & 0x1F
        if nal[0] & 0x80 or kind != want:
            raise _BadBox("a parameter set of the wrong type")
        i += 2 + n
    return i


def _avcc_findings(cfg: bytes, at: str) -> list[str]:
    if len(cfg) < 7 or cfg[0] != 1 or cfg[4] & 0xFC != 0xFC or cfg[5] & 0xE0 != 0xE0:
        return [f"an unusual avcC in {at}"]
    i = _nal_arrays(cfg, 6, cfg[5] & 0x1F, 7, False)
    i = _nal_arrays(cfg, i + 1, cfg[i], 8, False)
    if i < len(cfg) and cfg[1] not in (66, 77, 88):  # high profiles: chroma format, bit depths, SPS extensions
        if len(cfg) < i + 4 or cfg[i] & 0xFC != 0xFC or cfg[i + 1] & 0xF8 != 0xF8 or cfg[i + 2] & 0xF8 != 0xF8:
            return [f"an unusual avcC in {at}"]
        if cfg[i + 3]:
            return [f"SPS extensions in {at}"]
        i += 4
    if i != len(cfg):
        return [f"{len(cfg) - i} byte(s) after the parameter sets in {at}"]
    return []


def _hvcc_findings(cfg: bytes, at: str) -> list[str]:
    if (len(cfg) < 23 or cfg[0] != 1 or cfg[13] & 0xF0 != 0xF0 or cfg[15] & 0xFC != 0xFC or cfg[16] & 0xFC != 0xFC
            or cfg[17] & 0xF8 != 0xF8 or cfg[18] & 0xF8 != 0xF8):
        return [f"an unusual hvcC in {at}"]
    i = 23
    for _ in range(cfg[22]):
        kind = cfg[i] & 0x3F
        if cfg[i] & 0x40 or kind not in (32, 33, 34, 39, 40):  # VPS, SPS, PPS, SEI (checked in the frames)
            return [f"HEVC NAL units of type {kind} in {at}"]
        i = _nal_arrays(cfg, i + 3, int.from_bytes(cfg[i + 1 : i + 3], "big"), kind, True)
    if i != len(cfg):
        return [f"{len(cfg) - i} byte(s) after the parameter sets in {at}"]
    return []


def _av1c_findings(cfg: bytes, at: str) -> list[str]:
    from consentvid import media

    if len(cfg) < 4 or cfg[0] != 0x81 or cfg[3] & 0xE0 or (not cfg[3] & 0x10 and cfg[3] & 0x0F):
        return [f"an unusual av1C in {at}"]
    i = 4
    while i < len(cfg):
        h = cfg[i]
        if h & 0x81 or (h >> 3) & 0x0F != 1:  # forbidden/reserved bits; only sequence headers
            return [f"AV1 OBUs other than a sequence header in {at}"]
        i += 1 + ((h >> 2) & 1)
        if h & 0x02:
            try:
                size, i = media._leb128(cfg, i)
            except ConsentVidError:
                raise _BadBox("bad OBU size") from None
        else:
            size = len(cfg) - i
        if i + size > len(cfg):
            raise _BadBox("truncated OBU")
        i += size
    return []


def _descriptor(buf: bytes, i: int, end: int) -> tuple[int, int, int]:
    """(tag, body_start, body_end) of an MPEG-4 descriptor at buf[i]."""
    tag, i, size = buf[i], i + 1, 0
    for _ in range(4):
        if i >= end:
            raise _BadBox("truncated descriptor")
        byte, i = buf[i], i + 1
        size = (size << 7) | (byte & 0x7F)
        if not byte & 0x80:
            break
    else:
        raise _BadBox("bad descriptor size")
    if i + size > end:
        raise _BadBox("descriptor overruns its parent")
    return tag, i, i + size


def _esds_findings(body: bytes, at: str) -> list[str]:
    """ES_Descriptor with no URL, stream dependency or OCR stream; a
    DecoderConfigDescriptor for AAC/MP3 holding at most a short
    AudioSpecificConfig; the predefined SLConfig; nothing else."""
    unusual = [f"an unusual elementary stream descriptor in {at}"]
    if len(body) < 6 or any(body[:4]):
        return unusual
    tag, a, b = _descriptor(body, 4, len(body))
    if tag != 3 or b != len(body) or b - a < 3 or body[a + 2] & 0xE0:
        return unusual
    tag, da, db = _descriptor(body, a + 3, b)
    if tag != 4 or db - da < 13 or body[da] not in _AUDIO_OTI or body[da + 1] != 0x15:
        return unusual
    if da + 13 < db:
        tag, sa, sb = _descriptor(body, da + 13, db)
        if tag != 5 or sb != db or sb - sa > _MAX_AUDIO_CONFIG:
            return unusual
        if body[da] in (0x40, 0x66, 0x67, 0x68) and _aac_config_findings(body[sa:sb]):  # MPEG-4 / MPEG-2 AAC
            return unusual
    if db >= b:
        return unusual
    tag, la, lb = _descriptor(body, db, b)
    if tag != 6 or lb != b or lb - la != 1 or body[la] != 2:
        return unusual
    return []


def _aac_config_findings(asc: bytes) -> list[str]:
    """An AudioSpecificConfig must end at its last field: only zero bits may
    follow (R3C-01)."""
    from consentvid.paramsets import ParamError, aac_config_tail

    try:
        return ["bytes after the AAC configuration"] if aac_config_tail(asc) else []
    except ParamError as e:
        return [f"an AAC configuration this check can't parse ({e})"]


def _wave_findings(entry: bytes, body: bytes, at: str) -> list[str]:
    """QuickTime's 'wave' box as ffmpeg writes it for AAC: frma, an empty
    mp4a, esds, a terminator."""
    boxes = list(_boxes(body, 0, len(body)))
    kinds = [k for k, _, _ in boxes]
    if (kinds != [b"frma", b"mp4a", b"esds", bytes(4)] or body[boxes[0][1] : boxes[0][2]] != entry
            or body[boxes[1][1] : boxes[1][2]] != bytes(4) or boxes[3][1] != boxes[3][2]):
        return [f"an unusual 'wave' box in {at}"]
    return _esds_findings(body[boxes[2][1] : boxes[2][2]], f"{at}/esds")


# ------------------------------------- C-02: in-band data in the frames

# SEI payload types a post may carry, and the largest payload each may have
# (R2C-01). These carry only structured, numeric fields (HRD timing,
# recovery points, active parameter sets, HDR mastering display / light
# level, transfer characteristics), and ffmpeg's own parser must read each
# to its last bit (_cbs_trace_findings). Every other type is refused, the
# reserved ones included: their payload is opaque bytes.
_SEI_ALLOWED = {
    "h264": {0: 32, 1: 40, 6: 8, 137: 24, 144: 4, 147: 1},
    "hevc": {0: 64, 1: 64, 6: 8, 129: 16, 137: 24, 144: 4, 147: 1},
}
_SEI_EXACT = {137: 24, 144: 4, 147: 1}
_SEI_FILLER = 3
_SEI_USER_DATA_REGISTERED, _SEI_USER_DATA_UNREGISTERED = 4, 5
_SEI_NAMES = {2: "pan-scan", 45: "frame packing", 47: "display orientation", 132: "decoded picture hash",
              136: "time code"}
# User data: only the x264/x265 encoder-settings strings are accepted.
_ENCODER_SEI = {
    bytes.fromhex("dc45e9bde6d948b7962cd820d923eeef"): b"x264 - core ",
    bytes.fromhex("2ca2de09b51747dbbb55a4fe7fc2fc4e"): b"x265 (build ",
}
# Apple VideoToolbox writes user data under this UUID. Its layout (tagged
# 32- and 64-bit values) is undocumented, so what its values hold can't be
# pinned down: refused, and named in the message (R2C-03).
_APPLE_VT_SEI = bytes.fromhex("47564adc5c4c433f94efc5113cd143a8")
# NAL unit types stripping keeps (media._SEI_FILTERS), plus SEI (parsed)
# and filler (must be 0xFF bytes).
_NAL_RULES = {
    "h264": dict(header=1, kept=set(range(1, 6)) | set(range(7, 12)), sei={6}, filler=12,
                 type_of=lambda nal: nal[0] & 0x1F, bsf="h264_mp4toannexb", fmt="h264"),
    "hevc": dict(header=2, kept=set(range(0, 10)) | set(range(16, 22)) | set(range(32, 38)), sei={39, 40},
                 filler=38, type_of=lambda nal: (nal[0] >> 1) & 0x3F, bsf="hevc_mp4toannexb", fmt="hevc"),
}


def _annexb_findings(codec: str, path: Path, fmt: str, workdir: Path) -> list[str]:
    """Extract the first video stream as Annex B (the configuration's
    parameter sets and SEI included) and check every NAL unit; then have
    ffmpeg's parser read the parameter sets and SEI."""
    import mmap

    from consentvid import media

    rules = _NAL_RULES[codec]
    out = Path(workdir) / f"video.{rules['fmt']}"
    media._run("ffmpeg", ["-nostdin", "-v", "error", "-n", *media._INPUT_GUARDS, "-f", fmt, "-i", media._ff_path(path),
                          "-map", "0:V:0", "-c", "copy", "-bsf:v", rules["bsf"], "-f", rules["fmt"],
                          media._ff_path(out)],
               timeout=media._COPY_TIMEOUT_S, what=path.name)
    types: set[int] = set()
    try:
        if out.stat().st_size == 0:
            return ["an empty video stream"]
        with out.open("rb") as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as data:
            found = _nal_findings(data, codec, types)
    finally:
        out.unlink(missing_ok=True)
    return found or _cbs_trace_findings(codec, path, fmt, workdir, types)


def _nal_findings(data, codec: str, types: set[int] | None = None) -> list[str]:
    rules = _NAL_RULES[codec]
    found: list[str] = []
    chroma = 1  # chroma_format_idc of the last SPS, for the PPS after it
    i = data.find(b"\0\0\1")
    if i < 0 or any(data[:i]):
        return ["data outside the video's NAL units"]
    while i >= 0:
        start = i + 3
        nxt = data.find(b"\0\0\1", start)
        end = len(data) if nxt < 0 else nxt
        while end > start and data[end - 1] == 0:
            end -= 1
        i = nxt
        if end - start < rules["header"]:
            continue
        kind = rules["type_of"](data[start : start + 1])
        if codec == "h264" and kind in (7, 8):
            ps_found, chroma = _h264_param_set_findings(bytes(data[start:end]), chroma)
            found += ps_found
            continue
        if kind in rules["kept"]:
            continue
        nal = bytes(data[start:end])
        if kind in rules["sei"]:
            found += _sei_findings(nal, rules["header"], codec, types)
        elif kind == rules["filler"]:
            if nal[rules["header"] : -1].strip(b"\xff") or nal[-1:] != b"\x80":
                found.append(f"{codec} filler data holding other bytes")
        else:
            found.append(f"{codec} NAL units of type {kind}")
        if len(found) > 20:
            break
    return list(dict.fromkeys(found))


def _h264_param_set_findings(nal: bytes, chroma: int) -> tuple[list[str], int]:
    """An H.264 SPS or PPS must end in the byte holding its rbsp_stop_one_bit
    (trailing zero bytes were already dropped): bytes after it are read by no
    decoder and not by ffmpeg's trace either (R3C-01). Returns the findings
    and the chroma format for the next PPS (an SPS's own, else ``chroma``)."""
    from consentvid.paramsets import ParamError, trim_h264_param_set

    name = "SPS" if nal[0] & 0x1F == 7 else "PPS"
    try:
        _, cut, chroma = trim_h264_param_set(nal, chroma)
    except ParamError:
        return [f"an h264 {name} that this check can't parse"], chroma
    return ([f"{cut} byte(s) after the stop bit of an h264 {name}"] if cut else []), chroma


def _sei_findings(nal: bytes, header: int, codec: str, types: set[int] | None = None) -> list[str]:
    """The SEI messages of one SEI NAL unit against the allowlist (payload
    types seen are added to ``types``)."""
    rbsp = nal.replace(b"\0\0\3", b"\0\0")  # emulation prevention
    found: list[str] = []
    pos, n = header, len(rbsp)
    allowed = _SEI_ALLOWED[codec]

    def number() -> int:
        nonlocal pos
        value = 0
        while True:
            if pos >= n:
                raise IndexError
            byte = rbsp[pos]
            pos += 1
            value += byte
            if byte != 0xFF:
                return value

    try:
        while pos < n and rbsp[pos:] != b"\x80":
            ptype, psize = number(), number()
            if pos + psize > n:
                raise IndexError
            payload = rbsp[pos : pos + psize]
            pos += psize
            if types is not None:
                types.add(ptype)
            if ptype == _SEI_USER_DATA_UNREGISTERED:
                prefix = _ENCODER_SEI.get(payload[:16])
                text = payload[16:].rstrip(b"\0")
                if not (prefix and text.startswith(prefix) and all(32 <= c < 127 for c in text)):
                    uuid = payload[:16].hex()
                    apple = "; Apple VideoToolbox encoder data, whose fields can't be checked" if (
                        payload[:16] == _APPLE_VT_SEI) else ""
                    found.append(f"{codec} user-data SEI (UUID {uuid[:8]}-{uuid[8:12]}-{uuid[12:16]}-"
                                 f"{uuid[16:20]}-{uuid[20:]}{apple})")
            elif ptype == _SEI_USER_DATA_REGISTERED:
                found.append(f"{codec} registered user-data SEI (ITU-T T.35: captions, HDR10+ or vendor data)")
            elif ptype == _SEI_FILLER:
                if payload.strip(b"\xff"):
                    found.append(f"{codec} filler SEI holding other bytes")
            elif ptype in allowed:
                if psize > allowed[ptype] or psize != _SEI_EXACT.get(ptype, psize):
                    found.append(f"{codec} SEI of type {ptype} larger than its fields")
            else:
                name = f" ({_SEI_NAMES[ptype]})" if ptype in _SEI_NAMES else ""
                found.append(f"{codec} SEI of type {ptype}{name}")
    except IndexError:
        found.append(f"{codec} SEI that does not parse")
    return found


# The NAL types ffmpeg's trace reads: parameter sets and SEI (no slices).
_TRACE_PASS = {"h264": "6-8", "hevc": "32-34|39-40"}
_TRACE_LINE = re.compile(r"^\[trace_headers @ [^\]]*\] +\d+ +(\S+) +[01]+ = (-?\d+)\s*$")
_TRACE_ERROR = re.compile(r"\b(?:error|failed|invalid)\b", re.IGNORECASE)


def _cbs_trace_findings(codec: str, path: Path, fmt: str, workdir: Path, types: set[int]) -> list[str]:
    """ffmpeg's own bitstream parser (CBS, through the trace_headers
    bitstream filter) reads the parameter sets and every SEI message: each
    SEI message must parse to its last bit, with nothing left over (an
    allowed type padded with bytes shows as reserved_payload_extension_data,
    an unknown one as payload_byte[i]), and no parameter set may carry
    extension data. The trace stops at a parameter set's trailing bits and
    does not show bytes after them: _nal_findings cuts each H.264 SPS/PPS at
    its stop bit itself (R3C-01). HEVC parameter sets are not cut.
    A parse error stops ffmpeg (-xerror). The payload types ffmpeg read must
    be the ones _sei_findings read, so a change in the trace format fails
    closed (R2C-01)."""
    from consentvid import media

    log = Path(workdir) / "trace.log"
    media._run_log("ffmpeg", ["-nostdin", "-hide_banner", "-xerror", "-v", "info", *media._INPUT_GUARDS, "-f", fmt,
                              "-i", media._ff_path(path), "-map", "0:V:0", "-c", "copy", "-bsf:v",
                              f"filter_units=pass_types={_TRACE_PASS[codec]},trace_headers", "-f", "null", "-"],
                   log, timeout=media._COPY_TIMEOUT_S, what=path.name)
    found: list[str] = []
    traced: set[int] = set()
    ff, ptype, filler_left = 0, -1, 0
    try:
        with log.open(encoding="utf-8", errors="replace") as f:
            for line in f:
                if not line.startswith("[trace_headers"):
                    # -xerror already stops ffmpeg on a parse error; this
                    # also catches one it only logs. Only ffmpeg's own
                    # "[component @ ...]" lines: never the file name.
                    if line.startswith("[") and _TRACE_ERROR.search(line):
                        found.append(f"{codec} parameter sets or SEI that ffmpeg can't parse")
                    continue
                m = _TRACE_LINE.match(line)
                if not m:
                    continue  # a heading ("Picture Timing", "Packet: ...")
                name, value = m.group(1), int(m.group(2))
                if name == "ff_byte":  # in a payload type or size, or the bytes of a filler payload
                    if filler_left:
                        filler_left -= 1
                    else:
                        ff += 1
                    continue
                if name == "last_payload_type_byte":
                    ptype = 255 * ff + value
                    traced.add(ptype)
                elif name == "last_payload_size_byte":
                    filler_left = 255 * ff + value if ptype == _SEI_FILLER else 0
                elif name == "reserved_payload_extension_data" or name.startswith("payload_byte["):
                    found.append(f"{codec} SEI of type {ptype} holding bytes beyond its fields")
                elif "extension_data" in name:
                    found.append(f"{codec} parameter sets carrying extension data")
                elif name in ("slice_segment_header_extension_present_flag", "num_extra_slice_header_bits") and value:
                    found.append(f"{codec} slice-header extension bits")
                ff = 0
    finally:
        log.unlink(missing_ok=True)
    if not found and traced != types:
        found.append(f"{codec} SEI that ffmpeg reads differently from this check (payload types "
                     f"{sorted(traced)} vs {sorted(types)})")
    return list(dict.fromkeys(found))


def _av1_findings(path: Path, fmt: str, workdir: Path) -> list[str]:
    """AV1: no metadata OBU in the configuration, and stripping's OBU
    filter (which drops metadata, padding and reserved OBUs) changes no
    packet."""
    from consentvid import media

    for codec, cfg in media._stream_extradata(path):
        if codec == "av1":
            try:
                media._check_av1c(cfg)
            except ConsentVidError:
                return ["an AV1 configuration carrying metadata OBUs"]

    def packet_hashes(*bsf: str) -> list[str]:
        out = media._run("ffmpeg", ["-nostdin", "-v", "error", *media._INPUT_GUARDS, "-f", fmt, "-i",
                                    media._ff_path(path), "-map", "0:V:0", "-c", "copy", *bsf, "-f", "framemd5",
                                    "pipe:1"],
                         timeout=media._COPY_TIMEOUT_S, what=path.name)
        return [line for line in out.splitlines() if line and not line.startswith("#")]

    if packet_hashes() != packet_hashes("-bsf:v", media._SEI_FILTERS["av1"]):
        return ["AV1 metadata, padding or reserved OBUs in the frames"]
    return []


_POST_STREAM_CHECKS = {
    "h264": lambda path, fmt, workdir: _annexb_findings("h264", path, fmt, workdir),
    "hevc": lambda path, fmt, workdir: _annexb_findings("hevc", path, fmt, workdir),
    "av1": _av1_findings,
}


def _backend_identity(ref: dict) -> tuple[str, str] | None:
    """What actually identifies the stored object, independent of how the
    pointer is spelled (ipfs:// prefix, public base URL, trailing slash)."""
    if not isinstance(ref, dict):
        return None
    kind, value = ref.get("kind"), ref.get("value")
    if not isinstance(value, str) or not value:
        return None
    if kind == "r2":
        m = re.search(r"/(videos/sha256-[0-9a-f]{64})/?$", value)
        return ("r2", m.group(1)) if m else ("r2", value)
    if kind == "ipfs":
        return ("ipfs", value.removeprefix("ipfs://"))
    if kind == "peertube":
        return ("peertube", value.rstrip("/").rsplit("/", 1)[-1])
    return (str(kind), value)


def _bytes_shared(
    client: Client, did: str, ref: dict, content_hash: str | None, exclude_uri: str | None = None
) -> str | None:
    """URI of another of your video records using the same stored bytes, if
    any: same contentHash (R2 is content-addressed, so equal hashes share one
    object) or the same backend object however its pointer is spelled."""
    ident = _backend_identity(ref)
    for r in _list_records(client, did, VIDEO_NSIDS):
        if r.uri == exclude_uri:
            continue
        v = r.view
        if not v:
            continue
        if content_hash and v.get("contentHash") == content_hash:
            return r.uri
        if ident and _backend_identity(v.get("storageRef") or {}) == ident:
            return r.uri
    return None


_PENDING_UPLOAD = "pending-upload"
PDS_BLOB_MAX_SIZE = 300_000_000  # videoV2 #pdsBlobRef maxSize (Bluesky's video limit)
_BLOB_UPLOAD_TIMEOUT = 900.0  # seconds: up to 300 MB on a slow uplink


def _upload_pds_blob(client: Client, path: Path, ref: dict, mime: str) -> dict:
    """Upload ``path`` to the user's own PDS (com.atproto.repo.uploadBlob)
    and return the #pdsBlobRef storageRef for it. The PDS must store exactly
    these bytes (same CID and size); its sniffed mimeType is kept (records
    must carry the blob ref the PDS stores) but must name the same
    container. An unreferenced blob is garbage-collected by the PDS, so a
    failure afterwards leaves nothing to clean up."""
    from atproto_client import models
    from atproto_client.models.utils import get_response_model

    from consentvid.records import same_container

    data = path.read_bytes()
    try:
        resp = client.invoke_procedure(
            "com.atproto.repo.uploadBlob",
            data=data,
            input_encoding=mime,
            output_encoding="application/json",
            timeout=_BLOB_UPLOAD_TIMEOUT,
        )
    except Exception as e:
        from consentvid.identity import status_of

        if status_of(e) == 413 or "toolarge" in str(e).lower().replace(" ", ""):
            raise ConsentVidError(
                f"your PDS refused a {len(data)}-byte blob as too large (some PDSes accept only a few MB); "
                "use --storage-kind r2/ipfs/peertube instead"
            ) from e
        raise
    blob = get_response_model(resp, models.ComAtprotoRepoUploadBlob.Response).blob
    cid, got_mime, size = str(blob.cid), blob.mime_type, blob.size
    if cid != ref["value"] or size != ref["size"]:
        raise ConsentVidError(
            f"the PDS stored different bytes than were sent (CID {cid}, {size} bytes); not registering"
        )
    if not same_container(got_mime, mime):
        raise ConsentVidError(f"your PDS identified the file as {got_mime!r}, not {mime!r}; not registering")
    return {**ref, "mimeType": got_mime}


def _validation_view(record: dict) -> dict:
    """The record as validated before its upload pointer exists: the
    placeholder is swapped for a syntactically valid stand-in of its kind."""
    from consentvid import storage

    ref = record.get("storageRef") or {}
    if ref.get("value") != _PENDING_UPLOAD:
        return record
    kind = ref.get("kind")
    stand_in = "b" + "a" * 58 if kind == "ipfs" else "https://pending-upload.invalid/x"
    # The configured public base ends up in the record: check it (host, port)
    # before anything is uploaded.
    try:
        if kind == "r2":
            stand_in = f"{storage._r2_public_base()}/videos/{record.get('contentHash')}"
        elif kind == "peertube":
            base = storage.require_https("CONSENTVID_PEERTUBE_URL", os.environ.get("CONSENTVID_PEERTUBE_URL") or "")
            stand_in = f"{base.rstrip('/')}/w/pendingupload"
    except ConfigError:
        pass  # not configured: storage.upload refuses it
    return {**record, "storageRef": {**ref, "value": stand_in}}


def _register(client: Client, video_path: Path, **opts):
    """Register a video record (one createRecord). Returns (uri, cid, record)."""
    uri, cid, record, _ = _register_impl(client, video_path, **opts)
    return uri, cid, record


def _register_impl(
    client: Client,
    video_path: Path,
    *,
    title,
    description,
    language,
    tags,
    storage_kind,
    storage_value,
    keep_metadata,
    allow_duplicate,
    validate,
    self_labels=(),
    consent_for=None,
):
    """Strip, hash, upload and write the video record.

    With ``consent_for(video_uri, video_cid) -> consent record``, the video
    and its consent are written in ONE atomic com.atproto.repo.applyWrites
    commit, both under the same client-generated TID (the consent is the
    video's sidecar), with the video's CID computed locally. Either both
    records exist or neither does. Records are written as
    org.consentvid.videoV2 / consentV2. Returns (uri, cid, record, consent)
    where consent is None or (consent_uri, consent_cid, consent_record);
    ``record`` and ``consent_record`` are internal views (versions.py), and
    ``consent_for`` returns one too."""
    from consentvid import storage
    from consentvid.records import compute_cid, new_tid

    did = client.me.did
    kind = storage_kind or _default_storage()
    if kind == "local":
        _warn(
            "storage kind 'local': nobody else can fetch these bytes, so this clip "
            "can't appear in shared datasets. Use --storage-kind r2/ipfs/peertube/url."
        )
    if kind == PDS_KIND and storage_value:
        raise UsageError("--storage-kind pds uploads the file itself: drop --storage-value", param_hint="--storage-value")
    if kind == "url" and not storage_value:
        raise UsageError("--storage-kind url requires --storage-value https://...")
    if kind == "url" and not storage_value.startswith("https://"):
        raise UsageError("--storage-value for url must be an https:// URL")
    if storage_value is not None:
        from consentvid.validate import storage_ref_errors

        errs = storage_ref_errors({"kind": kind, "value": storage_value})
        if errs:
            raise UsageError(errs[0], param_hint="--storage-value")

    _note_strict_validation(validate)
    _secure_config_dir()
    with tempfile.TemporaryDirectory(dir=CONFIG_DIR) as tmp:
        path, probe, content_hash = _prepare_bytes(video_path, kind, keep_metadata, Path(tmp), bool(storage_value))

        if not allow_duplicate:
            for r in _list_records(client, did, VIDEO_NSIDS):
                if r.view.get("contentHash") == content_hash:
                    raise AlreadyRegistered(
                        f"these bytes are already registered as {r.uri} "
                        "(pass --allow-duplicate to register again)",
                        uri=r.uri,
                    )

        record = {
            "title": title,
            "contentHash": content_hash,
            "storageRef": {"kind": kind, "value": storage_value or ""},
            "createdAt": now_iso(),
            "size": path.stat().st_size,
        }
        if mime := mime_for(path):
            record["mimeType"] = mime
        if description:
            record["description"] = description
        if language:
            record["language"] = language
        if tags:
            record["tags"] = list(dict.fromkeys(tags))
        if self_labels:
            record["labels"] = list(dict.fromkeys(self_labels))
        if probe:
            record.update(probe.record_fields())
        if kind == "local" and not storage_value:
            # A content-derived name: camera file names (PXL_20261106_101530123,
            # VID-YYYYMMDD-WA..., DJI_0001) leak the capture time and device
            # that sanitising strips, and the record is public.
            record["storageRef"]["value"] = f"{content_hash}{path.suffix.lower()}"
            _info(
                f"Published file name: {record['storageRef']['value']} (rename or link your local copy "
                "to it if you want tools to find it)"
            )
        uploading = kind in storage.UPLOAD_KINDS and not storage_value
        if uploading:
            record["storageRef"]["value"] = _PENDING_UPLOAD
        if kind == PDS_KIND:
            # The blob's CID and size are known before the upload (raw codec,
            # sha-256), so the record validates exactly; only the blob's
            # mimeType comes from the PDS's own sniffing, after the upload.
            if not record.get("mimeType"):
                raise UsageError(
                    f"{video_path.name}: unknown video container; a PDS blob needs one of "
                    + ", ".join(sorted({".mp4", ".mov", ".webm", ".mkv", ".avi", ".m4v"}))
                )
            if record["size"] > PDS_BLOB_MAX_SIZE:
                raise UsageError(
                    f"{video_path.name} is {record['size']} bytes; a PDS blob may be at most "
                    f"{PDS_BLOB_MAX_SIZE} (300 MB). Use --storage-kind r2/ipfs/peertube for larger files."
                )
            record["storageRef"] = {
                "kind": PDS_KIND,
                "value": raw_cid_from_sha256(content_hash),
                "mimeType": record["mimeType"],
                "size": record["size"],
            }
        # A client-chosen key (createRecord and applyWrites both take one), so
        # a write whose response is lost can be looked up afterwards.
        rkey = new_tid()
        video_uri = f"at://{did}/{VIDEO_V2_NSID}/{rkey}"
        # Validate BEFORE uploading so a bad record never leaves orphaned bytes.
        stand_in = versions.video_record_v2(_validation_view(record))
        _check_before_write(VIDEO_V2_NSID, stand_in, did, rkey)
        if consent_for:
            first = consent_for(video_uri, compute_cid(stand_in))
            _check_before_write(CONSENT_V2_NSID, versions.consent_record_v2(first), did, rkey)
            _check_account(did, first)

        uploaded = False  # True only if THIS call created the stored object
        consent = None
        try:
            if uploading:
                _info(f"Uploading to {kind} ...")
                result = storage.upload(kind, path, content_hash=content_hash, title=title)
                record["storageRef"]["value"] = result.value
                uploaded = result.created
                _info(f"  -> {record['storageRef']['value']}")
                _check_before_write(VIDEO_V2_NSID, versions.video_record_v2(record), did, rkey)
            if kind == PDS_KIND:
                _info("Uploading to your PDS ...")
                record["storageRef"] = _upload_pds_blob(client, path, record["storageRef"], record["mimeType"])
                _check_before_write(VIDEO_V2_NSID, versions.video_record_v2(record), did, rkey)
            if consent_for:
                uri, cid, consent = _write_video_and_consent(client, did, rkey, record, consent_for, validate)
            else:
                resp = client.com.atproto.repo.create_record(
                    _write_params(did, VIDEO_V2_NSID, versions.video_record_v2(record), validate, rkey=rkey)
                )
                uri, cid = resp.uri, resp.cid
                _note_validation(resp)
        except Exception as e:
            if _rate_limited(e):
                # The PDS refused for now; a re-run reuses the stored bytes.
                raise _rate_limit_error(e) from e
            if not _definite_refusal(e):
                # The request may have been committed and only the answer
                # lost (a timeout, a dropped connection, a 5xx after the
                # commit): look the records up by their known key.
                outcome = _write_outcome(client, did, rkey, record, consent_for is not None)
                if outcome is not None:
                    _warn("the PDS committed the write although the response was lost")
                    uri, cid, consent = outcome
                    return uri, cid, record, consent
            if uploaded:
                try:
                    other = _bytes_shared(client, did, record["storageRef"], content_hash)
                except Exception:  # noqa: BLE001 — can't tell: keep the bytes
                    other = "an unknown record (could not check)"
                if other:
                    _warn(f"record creation failed; keeping the stored bytes (also used by {other})")
                else:
                    _warn("record creation failed; removing the uploaded bytes")
                    try:
                        storage.delete_bytes(record["storageRef"], content_hash)
                    except Exception as cleanup:  # noqa: BLE001
                        _warn(f"cleanup failed, remove manually: {cleanup}")
            raise
    return uri, cid, record, consent


def _register_post(
    client: Client,
    post_ref: str,
    *,
    title,
    description,
    language,
    tags,
    keep_metadata,
    allow_duplicate,
    validate,
    consent_for,
    self_labels=(),
    **_ignored,
):
    """Register the video of one of the user's own Bluesky posts (videoV2
    #bskyPostRef) and its consent in one applyWrites commit. The bytes are
    downloaded from the PDS only to check them (hash, metadata, size); they
    stay where they are. Returns (uri, cid, record, consent) like
    _register_impl."""
    from consentvid import bsky, media
    from consentvid.records import compute_cid, new_tid
    from consentvid.validate import is_language
    from consentvid.verify import fetch_verified
    from consentvid.versions import content_hash_of_cid

    did = client.me.did
    try:
        post_at = bsky.resolve_post_uri(post_ref)
    except ValueError as e:
        raise UsageError(str(e), param_hint="--from-post") from None
    if post_at.did != did:
        raise ConsentVidError(
            f"that post belongs to {_safe(post_at.did)}, not to you ({_safe(did)}): "
            "you can only contribute your own videos"
        )
    post = fetch_verified(post_at)
    if not post.present:
        raise ConsentVidError(f"post {_safe(post_at)} doesn't exist (deleted?)")
    blob = bsky.video_blob_of(post.value)
    if blob is None:
        raise ConsentVidError("that post has no video (app.bsky.embed.video)")
    content_hash = content_hash_of_cid(blob.cid)
    if content_hash is None:
        raise ConsentVidError(f"the post's video blob {_safe(blob.cid)} is not a raw sha-256 CID")
    if not allow_duplicate:
        for r in _list_records(client, did, VIDEO_NSIDS):
            if r.view.get("contentHash") == content_hash:
                raise AlreadyRegistered(
                    f"this video is already registered as {r.uri} (pass --allow-duplicate to register again)",
                    uri=r.uri,
                )

    _note_strict_validation(validate)
    _secure_config_dir()
    with tempfile.TemporaryDirectory(dir=CONFIG_DIR) as tmp:
        _info("Downloading the post's video from your PDS to check it ...")
        path = bsky.download_blob(did, blob.cid, Path(tmp))
        size = path.stat().st_size
        probe = media.probe(path)
        if probe is None:
            if not keep_metadata:
                raise ConfigError(
                    "ffprobe is needed to check the post's video for identifying metadata "
                    "(brew install ffmpeg), or pass --keep-metadata"
                )
            _warn("ffprobe not found: can't read duration/size or check for metadata")
        elif probe.needs_sanitising:
            listed = ", ".join(_safe(f) for f in probe.listed())
            if not keep_metadata:
                raise ConsentVidError(
                    f"the post's video carries identifying metadata ({listed}). It can't be stripped without "
                    "changing the bytes the post holds: delete the post and post a stripped copy "
                    "(consentvid register-video strips files), or pass --keep-metadata to include it anyway."
                )
            _warn(f"including the post's video WITH identifying metadata: {listed}")
        if not keep_metadata:
            # ffprobe lists tags only: GPS and serials in SEI, vendor boxes
            # or extra tracks don't show. Check the boxes and the frames (C-02).
            _check_post_video_is_stripped(path, blob.mime_type, content_hash, Path(tmp), probe)

    record = {
        "title": title or bsky.default_title(post.value),
        "contentHash": content_hash,
        "storageRef": {"kind": "bsky", "value": blob.cid, "post": {"uri": str(post_at), "cid": post.cid}},
        "createdAt": now_iso(),
        "size": size,
    }
    if blob.mime_type in VIDEO_MIME_TYPES:
        record["mimeType"] = blob.mime_type
    if description:
        record["description"] = description
    langs = [language] if language else [
        x for x in (post.value.get("langs") or []) if isinstance(x, str) and is_language(x)
    ][:3]
    if langs:
        record["langs"] = list(dict.fromkeys(langs))
    if tags:
        record["tags"] = list(dict.fromkeys(tags))
    if self_labels:
        record["labels"] = list(dict.fromkeys(self_labels))
    if probe:
        record.update(probe.record_fields())
    rkey = new_tid()
    video_uri = f"at://{did}/{VIDEO_V2_NSID}/{rkey}"
    rec_v2 = versions.video_record_v2(record)
    _check_before_write(VIDEO_V2_NSID, rec_v2, did, rkey)
    first = consent_for(video_uri, compute_cid(rec_v2))
    _check_before_write(CONSENT_V2_NSID, versions.consent_record_v2(first), did, rkey)
    _check_account(did, first)
    try:
        uri, cid, consent = _write_video_and_consent(client, did, rkey, record, consent_for, validate)
    except Exception as e:
        if _rate_limited(e):
            raise _rate_limit_error(e) from e
        if not _definite_refusal(e):
            outcome = _write_outcome(client, did, rkey, record, True)
            if outcome is not None:
                _warn("the PDS committed the write although the response was lost")
                return (*outcome[:2], record, outcome[2])
        raise
    return uri, cid, record, consent


def _definite_refusal(e: BaseException) -> bool:
    """The PDS answered the write with a 4xx: nothing was committed. Anything
    else (a timeout, a network error, a 5xx, no answer) may have been
    committed with only the response lost."""
    from consentvid.identity import status_of

    code = status_of(e)
    if isinstance(code, int) and 400 <= code < 500:
        return True
    return _xrpc_error_name(e) in ("InvalidRequest", "InvalidSwap") or "InvalidSwap" in str(e)


def _write_outcome(client: Client, did: str, rkey: str, video: dict, with_consent: bool):
    """After a write whose outcome is unknown: did it commit? Returns
    (video uri, video cid, consent or None) if the records are there as we
    wrote them, None if nothing was written. Raises ConsentVidError if
    that can't be told (the check failed, or something else is there)."""
    from consentvid.records import compute_cid

    unknown = ConsentVidError(
        "the outcome of the write is unknown; run `consentvid list` to check (the uploaded bytes are kept)"
    )
    try:
        got = _get_record_or_none(client, did, VIDEO_V2_NSID, rkey)
        consent = _get_record_or_none(client, did, CONSENT_V2_NSID, rkey) if with_consent else None
    except Exception as check:
        raise unknown from check
    if got is None and consent is None:
        return None  # nothing was written: the usual failure path
    vcid = compute_cid(versions.video_record_v2(video))
    if got is None or str(got.cid) != vcid:
        raise unknown
    uri = f"at://{did}/{VIDEO_V2_NSID}/{rkey}"
    if not with_consent:
        return uri, vcid, None
    value = to_dict(consent.value) if consent is not None else None
    view = versions.consent_view(CONSENT_V2_NSID, value) if isinstance(value, dict) else None
    if view is None or view.get("videoCid") != vcid:
        raise unknown
    return uri, vcid, (f"at://{did}/{CONSENT_V2_NSID}/{rkey}", str(consent.cid), view)


def _write_video_and_consent(client: Client, did: str, rkey: str, video: dict, consent_for, validate):
    """One applyWrites commit creating the video and its sidecar consent
    (videoV2 + consentV2). ``video`` and the consent are internal views."""
    from consentvid.records import compute_cid

    video_uri = f"at://{did}/{VIDEO_V2_NSID}/{rkey}"
    video_rec = versions.video_record_v2(video)
    vcid = compute_cid(video_rec)
    consent = consent_for(video_uri, vcid)
    consent_rec = versions.consent_record_v2(consent)
    _check_before_write(CONSENT_V2_NSID, consent_rec, did, rkey)
    params = {
        "repo": did,
        "writes": [
            {"$type": "com.atproto.repo.applyWrites#create", "collection": VIDEO_V2_NSID, "rkey": rkey,
             "value": video_rec},
            {"$type": "com.atproto.repo.applyWrites#create", "collection": CONSENT_V2_NSID, "rkey": rkey,
             "value": consent_rec},
        ],
    }
    v = _validate_flag(validate)
    if v is not None:
        params["validate"] = v
    resp = client.com.atproto.repo.apply_writes(params)
    results = list(getattr(resp, "results", None) or [])
    _note_validation(*results)
    consent_uri = f"at://{did}/{CONSENT_V2_NSID}/{rkey}"
    consent_cid = (
        str(results[1].cid) if len(results) > 1 and getattr(results[1], "cid", None) else compute_cid(consent_rec)
    )
    if results and getattr(results[0], "cid", None) and str(results[0].cid) != vcid:
        # The PDS stored the video under a different CID than we computed
        # (it re-encoded the record?): re-pin the consent to the real one.
        actual = str(results[0].cid)
        _warn(f"the PDS assigned the video CID {_safe(actual)}, not {vcid}; re-pinning the consent to it")
        consent = {**consent, "videoCid": actual}
        consent_rec = versions.consent_record_v2(consent)
        _check_before_write(CONSENT_V2_NSID, consent_rec, did, rkey)
        fix = _write_params(did, CONSENT_V2_NSID, consent_rec, validate, rkey=rkey)
        fix["swapRecord"] = consent_cid
        consent_cid = str(client.com.atproto.repo.put_record(fix).cid)
        vcid = actual
    return video_uri, vcid, (consent_uri, consent_cid, consent)


def _consent_record(video_uri: str, video_cid: str, *, modalities, purposes, model_classes, expires_at,
                    compensation, people, rights_basis, capture_provenance, **_ignored) -> dict:
    """The internal view (versions.py) of a new consent; writers publish it
    with versions.consent_record_v2."""
    record = {
        "videoUri": video_uri,
        "videoCid": video_cid,
        "modalities": list(dict.fromkeys(modalities)),
        "purposes": list(dict.fromkeys(purposes)),
        "modelClasses": list(dict.fromkeys(model_classes)),
        "compensation": compensation,
        "revocable": True,
        "authorshipAttested": True,
        "rightsBasis": rights_basis,
        "captureProvenance": capture_provenance,
        "peoplePresent": people,
        "adultAttested": True,
        "createdAt": now_iso(),
    }
    if expires_at:
        record["expiresAt"] = _parse_expiry(expires_at)
    return record


def _attach(
    client: Client,
    video_uri: str,
    *,
    modalities,
    purposes,
    model_classes,
    expires_at,
    compensation,
    attest,
    people,
    adult,
    rights_basis,
    capture_provenance,
    replace,
    validate,
):
    """Write the video's consent: a sidecar record under the video's own
    record key, so the PDS itself keeps it to one per video."""
    _require_attestation(attest)
    if not (modalities and purposes and model_classes and people and adult):
        raise ConsentVidError("consent terms, --people and --attest-adult are required")
    did = client.me.did
    try:
        vat = parse_at_uri(video_uri)
        if vat.collection == VIDEO_NSID:
            raise ValueError(
                f"{video_uri} is a version-1 video record; new consents are written as "
                f"{CONSENT_V2_NSID}, which binds only {VIDEO_V2_NSID} records. Register the video again "
                "(consentvid contribute) and revoke the old record"
            )
        vat = parse_at_uri(video_uri, VIDEO_V2_NSID)
    except ValueError as e:
        raise UsageError(str(e), param_hint="VIDEO_URI") from None
    if vat.did != did:
        raise ConsentVidError(
            f"{video_uri} is not in your repo ({did}): you can only consent for videos you registered"
        )
    video = client.com.atproto.repo.get_record({"repo": did, "collection": VIDEO_V2_NSID, "rkey": vat.rkey})
    record = _consent_record(
        str(vat),
        str(video.cid),
        modalities=modalities,
        purposes=purposes,
        model_classes=model_classes,
        expires_at=expires_at,
        compensation=compensation,
        people=people,
        rights_basis=rights_basis,
        capture_provenance=capture_provenance,
    )
    consent_rec = versions.consent_record_v2(record)
    _check_before_write(CONSENT_V2_NSID, consent_rec, did, vat.rkey)
    _check_account(did, record)
    consent_uri = f"at://{did}/{CONSENT_V2_NSID}/{vat.rkey}"
    exists_msg = (
        f"this video already has consent {consent_uri}; pass --replace to change its terms "
        "(downstream datasets will see it as modified) or `consentvid revoke` it"
    )
    params = _write_params(did, CONSENT_V2_NSID, consent_rec, validate, rkey=vat.rkey)
    if replace:
        current = _get_record_or_none(client, did, CONSENT_V2_NSID, vat.rkey)
        if current is not None:
            params["swapRecord"] = str(current.cid)
            try:
                resp = client.com.atproto.repo.put_record(params)
            except Exception as e:
                if _xrpc_error_name(e) == "InvalidSwap" or "InvalidSwap" in str(e):
                    raise ConsentVidError("the consent changed concurrently; re-run") from e
                raise
            return resp.uri, resp.cid, record, True
    try:
        resp = client.com.atproto.repo.create_record(params)
    except Exception as e:
        # A create under an existing key fails on the PDS: say why.
        try:
            exists = _get_record_or_none(client, did, CONSENT_V2_NSID, vat.rkey) is not None
        except Exception:  # noqa: BLE001 — report the original error
            exists = False
        if exists:
            raise ConsentVidError(exists_msg) from e
        raise
    return resp.uri, resp.cid, record, False


_APPLY_WRITES_MAX = 200  # reference PDS limit per applyWrites call


def _delete_in_one_commit(
    client: Client, did: str, targets: list[tuple[str, str]], swap_commit: str | None = None
) -> None:
    """Delete (collection, rkey) pairs with com.atproto.repo.applyWrites:
    one atomic commit (several only past the 200-operation limit, in the
    order given). ``swap_commit`` guards the first commit: the PDS refuses it
    (InvalidSwap) if the repo head moved since it was read."""
    for i in range(0, len(targets), _APPLY_WRITES_MAX):
        chunk = targets[i : i + _APPLY_WRITES_MAX]
        params = {
            "repo": did,
            "writes": [
                {"$type": "com.atproto.repo.applyWrites#delete", "collection": c, "rkey": k} for c, k in chunk
            ],
        }
        if swap_commit and i == 0:
            params["swapCommit"] = swap_commit
        client.com.atproto.repo.apply_writes(params)


def _invalid_swap(e: BaseException) -> bool:
    return _xrpc_error_name(e) == "InvalidSwap" or "InvalidSwap" in str(e)


_REVOKE_ATTEMPTS = 5


_revoke_sleep = time.sleep  # tests replace this


def _revoke_fingerprint(video: dict, linked: list, twins: list = ()) -> tuple:
    """What a confirmed video revoke deletes: the consent keys and the video
    version (its storage pointer and content hash), and the other records of
    the same bytes withdrawn with it."""
    return (
        tuple(sorted(k for _, k in linked)),
        json.dumps(video.get("storageRef"), sort_keys=True),
        video.get("contentHash"),
        tuple(sorted((t.uri, tuple(sorted(k for _, k in t.consents))) for t in twins)),
    )


def _video_and_consents(client: Client, did: str, uri: str, rkey: str, video_nsid: str):
    """(video view, [(consent uri, rkey)]) of one video of either version
    (its consents are of the same version)."""
    consent_nsid = CONSENT_FOR_VIDEO[video_nsid]
    raw = to_dict(client.com.atproto.repo.get_record({"repo": did, "collection": video_nsid, "rkey": rkey}).value)
    video = versions.video_view(video_nsid, raw, did) if isinstance(raw, dict) else {}
    linked: dict[str, str] = {}
    # The sidecar (same record key), whatever its videoUri says: readers
    # ignore a mismatched one, but it would stay public as an orphan.
    if _get_record_or_none(client, did, consent_nsid, rkey) is not None:
        linked[rkey] = f"at://{did}/{consent_nsid}/{rkey}"
    # Legacy consents keyed otherwise.
    for r in _list_records(client, did, (consent_nsid,)):
        try:
            cat = parse_at_uri(r.uri, consent_nsid)
        except ValueError:
            continue
        if cat.did == did and r.view.get("videoUri") == uri:
            linked.setdefault(cat.rkey, r.uri)
    return video, [(u, k) for k, u in linked.items()]


class _Twin:
    """Another of the contributor's video records committing to the same
    bytes (V-01): withdrawn with the one named, unless asked not to."""

    __slots__ = ("consents", "nsid", "rkey", "uri", "video")

    def __init__(self, uri, nsid, rkey, video, consents):
        self.uri, self.nsid, self.rkey, self.video, self.consents = uri, nsid, rkey, video, consents


def _same_bytes_twins(client: Client, did: str, uri: str, content_hash: str | None) -> list[_Twin]:
    """Every other video record of yours (either version) with this
    contentHash, with its consents. Revocation is per record: without this,
    withdrawing one registration leaves another of the same video
    consented."""
    if not content_hash:
        return []
    twins = []
    for r in _list_records(client, did, VIDEO_NSIDS):
        if r.uri != uri and r.view.get("contentHash") == content_hash:
            video, consents = _video_and_consents(client, did, r.uri, r.rkey, r.nsid)
            twins.append(_Twin(r.uri, r.nsid, r.rkey, video, consents))
    return twins


def _video_revoke_plan(
    client: Client, did: str, uri: str, rkey: str, video_nsid: str = VIDEO_NSID, *, same_bytes: bool = True
):
    """(repo head CID, video view, [(consent uri, rkey)], [_Twin]) for
    revoking a video of either version. The head is read first, so any
    write after it makes the guarded applyWrites fail instead of leaving a
    consent behind."""
    head = str(client.com.atproto.sync.get_latest_commit({"did": did}).cid)
    video, linked = _video_and_consents(client, did, uri, rkey, video_nsid)
    twins = _same_bytes_twins(client, did, uri, video.get("contentHash")) if same_bytes else []
    return head, video, linked, twins


class RevokePlan:
    """What a revoke is about to delete, handed to a ``confirm`` callback.
    ``consents``: every consent URI withdrawn; ``others``: the other video
    records of the same bytes deleted with the video (their consents are in
    ``consents``). ``changed``: what would be deleted changed since an
    earlier confirmation."""

    __slots__ = ("changed", "consents", "delete_bytes", "kind", "others", "uri", "video")

    def __init__(self, uri, kind, video, consents, delete_bytes, changed=False, others=()):
        self.uri, self.kind, self.video = uri, kind, video
        self.consents, self.delete_bytes, self.changed = consents, delete_bytes, changed
        self.others = list(others)


class RevokeOutcome:
    """What a revoke did: the consent URIs withdrawn, the video URI deleted
    (None when only a consent was withdrawn), other video records of the
    same bytes deleted with it, and the bytes' fate: ``bytes_deleted`` only
    when the storage service confirmed the deletion, ``bytes_deletion_expected``
    when it was left to a server and can't be confirmed (a PDS blob).
    ``bytes_left_public``: deleting the bytes was asked for, but this tool
    can't delete them and they stay public (a self-hosted URL, a Bluesky
    post); ``bytes_note`` says what to do (R3C-02)."""

    __slots__ = ("also_deleted", "bytes_deleted", "bytes_deletion_expected", "bytes_left_public", "bytes_note",
                 "video_deleted", "withdrawn")

    def __init__(self, withdrawn, video_deleted=None, bytes_deleted=False, bytes_note=None, also_deleted=(),
                 bytes_deletion_expected=False, bytes_left_public=False):
        self.withdrawn, self.video_deleted = withdrawn, video_deleted
        self.bytes_deleted, self.bytes_note = bytes_deleted, bytes_note
        self.also_deleted = list(also_deleted)
        self.bytes_deletion_expected = bytes_deletion_expected
        self.bytes_left_public = bytes_left_public


def _consent_video(client: Client, did: str, at) -> tuple[str, str, str] | None:
    """(uri, nsid, rkey) of the video a consent of yours is for: its
    videoUri, else its sidecar video. None if that video isn't there."""
    video_nsid = VIDEO_FOR_CONSENT[at.collection]
    rkey = at.rkey
    rec = _get_record_or_none(client, did, at.collection, at.rkey)
    raw = to_dict(rec.value) if rec is not None else None
    if isinstance(raw, dict):
        try:
            vat = parse_at_uri(versions.consent_view(at.collection, raw).get("videoUri"), video_nsid)
            if vat.did == did:
                rkey = vat.rkey
        except (ValueError, TypeError):
            pass
    if _get_record_or_none(client, did, video_nsid, rkey) is None:
        return None
    return f"at://{did}/{video_nsid}/{rkey}", video_nsid, rkey


def _revoke_consent(client: Client, did: str, uri: str, at, ask, same_bytes: bool) -> RevokeOutcome:
    """Withdraw one consent (and, with ``same_bytes``, the consents of your
    other registrations of the same video bytes), leaving the video records.
    Warns that those and their bytes stay public (P-16)."""
    found = _consent_video(client, did, at)
    twins: list[_Twin] = []
    if found and same_bytes:
        video_uri, video_nsid, video_rkey = found
        video, _ = _video_and_consents(client, did, video_uri, video_rkey, video_nsid)
        twins = _same_bytes_twins(client, did, video_uri, video.get("contentHash"))
    others = [(t.nsid, k, u) for t in twins for u, k in t.consents if u != uri]
    ask(RevokePlan(uri, "consent", None, [uri, *(u for _, _, u in others)], False))
    if others:
        targets = [(at.collection, at.rkey), *((CONSENT_FOR_VIDEO[n], k) for n, k, _ in others)]
        _delete_in_one_commit(client, did, targets)
    else:
        client.com.atproto.repo.delete_record({"repo": did, "collection": at.collection, "rkey": at.rkey})
    _success(f"Withdrawn: {uri}")
    for _, _, u in others:
        _info(f"Withdrawn: {u} (another registration of the same video bytes)")
    remaining = ([found[0]] if found else []) + [t.uri for t in twins]
    if remaining:
        _warn(
            f"the video record(s) {', '.join(remaining)} and the stored bytes remain public; "
            "revoke the video URI to remove the record (and --delete-bytes for the bytes)"
        )
    return RevokeOutcome([uri, *(u for _, _, u in others)])


def _revoke(
    client: Client,
    uri: str,
    *,
    delete_bytes: bool = False,
    confirm: Callable[[RevokePlan], bool] | None = None,
    same_bytes: bool = True,
) -> RevokeOutcome:
    """Withdraw consent: delete a consent receipt, or a video together with
    all its consents in one atomic commit. ``confirm(plan)`` is asked before
    anything is deleted (and again only if what would be deleted changes);
    returning False raises Cancelled. Without it nothing is asked.

    Revocation is per record, so with ``same_bytes`` (the default) your
    other video records with the same contentHash (either record version)
    are withdrawn too, in the same commit: their consents, and with a video
    URI the records themselves (V-01)."""
    import random

    from consentvid import storage

    try:
        at = parse_at_uri(uri)
    except ValueError as e:
        raise UsageError(str(e), param_hint="URI") from None
    if at.collection not in RECORD_NSIDS:
        raise ConsentVidError(f"not a ConsentVid record: {at.collection}")
    if at.collection in CONSENT_NSIDS and delete_bytes:
        raise UsageError("--delete-bytes applies when revoking a video URI")
    did = client.me.did
    if at.did != did:
        raise ConsentVidError(f"not your record (it belongs to {at.did})")

    def ask(plan: RevokePlan) -> None:
        if confirm is not None and not confirm(plan):
            raise Cancelled("revoke cancelled; nothing was deleted")

    if at.collection in CONSENT_NSIDS:
        return _revoke_consent(client, did, uri, at, ask, same_bytes)

    def plan_of(video, linked, twins, changed=False) -> RevokePlan:
        consents = [u for u, _ in linked] + [u for t in twins for u, _ in t.consents]
        return RevokePlan(uri, "video", video, consents, delete_bytes, changed, others=[t.uri for t in twins])

    # Plan, confirm, commit. swapCommit guards the WHOLE repo, which is the
    # contributor's everyday Bluesky repo: a like while a confirmation waits
    # must not make withdrawal fail. So the confirmation is for WHAT is
    # deleted (the consents and the video version), and the commit re-reads
    # the head right before it is sent, retrying a few times without asking
    # again unless what would be deleted changed (R3-05).
    _, video, linked, twins = _video_revoke_plan(client, did, uri, at.rkey, at.collection, same_bytes=same_bytes)
    ask(plan_of(video, linked, twins))
    confirmed = _revoke_fingerprint(video, linked, twins)
    for attempt in range(1, _REVOKE_ATTEMPTS + 1):
        head, video, linked, twins = _video_revoke_plan(
            client, did, uri, at.rkey, at.collection, same_bytes=same_bytes
        )
        if _revoke_fingerprint(video, linked, twins) != confirmed:
            _warn("what this revoke deletes changed since you confirmed it")
            ask(plan_of(video, linked, twins, changed=True))
            confirmed = _revoke_fingerprint(video, linked, twins)
        # Consents first, the video named last.
        targets = [(CONSENT_FOR_VIDEO[at.collection], rkey) for _, rkey in linked]
        for t in twins:
            targets += [(CONSENT_FOR_VIDEO[t.nsid], rkey) for _, rkey in t.consents] + [(t.nsid, t.rkey)]
        targets.append((at.collection, at.rkey))
        try:
            _delete_in_one_commit(client, did, targets, swap_commit=head)
            break
        except Exception as e:
            if not _invalid_swap(e):
                raise
            if attempt == _REVOKE_ATTEMPTS:
                raise ConsentVidError("your repo kept changing during revoke; re-run") from e
            _revoke_sleep(random.uniform(0.2, 1.0))
    ref = video.get("storageRef", {})  # the version that was actually deleted
    for c_uri, _ in linked:
        _info(f"Withdrawn: {c_uri}")
    _info(f"Deleted video record: {uri}")
    for t in twins:
        for c_uri, _ in t.consents:
            _info(f"Withdrawn: {c_uri}")
        _info(f"Deleted video record: {t.uri} (another registration of the same video bytes)")
        twin_ref = t.video.get("storageRef") or {}
        if _backend_identity(twin_ref) != _backend_identity(ref) and storage.public_url(twin_ref):
            _warn(f"{t.uri} pointed at other stored bytes, still at {storage.public_url(twin_ref)}: delete them yourself")
    outcome = RevokeOutcome(
        [u for u, _ in linked] + [u for t in twins for u, _ in t.consents], uri, also_deleted=[t.uri for t in twins]
    )
    if ref.get("kind") == PDS_KIND:
        # A PDS blob lives while any record in the repo references it: with
        # the video record gone, the PDS frees it unless another record still
        # points at the same bytes.
        other = _bytes_shared(client, did, ref, video.get("contentHash"), exclude_uri=uri)
        if other:
            outcome.bytes_note = f"your PDS keeps the video blob: another of your videos references it ({other})"
            _warn(outcome.bytes_note)
        else:
            # Expected, not confirmed (R2C-05): only ConsentVid records were
            # checked, and the PDS frees the blob on its own schedule.
            outcome.bytes_note = (
                "deletion expected, not confirmed: your PDS deletes the video blob once no record references "
                "it. No ConsentVid record of yours does now, but another record (e.g. a Bluesky post of the "
                "same file) would keep it, and this tool can't see the PDS delete it"
            )
            outcome.bytes_deletion_expected = True
            _info(outcome.bytes_note)
        return outcome
    if delete_bytes:
        other = _bytes_shared(client, did, ref, video.get("contentHash"), exclude_uri=uri)
        if other:
            outcome.bytes_note = f"not deleting the bytes: another of your videos uses them ({other})"
            _warn(outcome.bytes_note)
        elif ref.get("kind") not in storage.DELETABLE_KINDS:
            # Nothing this tool can delete (R3C-02): say what to do instead.
            outcome.bytes_note = storage.manual_removal(ref)
            outcome.bytes_left_public = storage.bytes_stay_public(ref)
            (_warn if outcome.bytes_left_public else _info)(outcome.bytes_note)
        else:
            try:
                outcome.bytes_deleted, outcome.bytes_note = storage.delete_bytes(ref, video.get("contentHash") or "")
                _info(outcome.bytes_note)
            except Exception as e:
                where = storage.public_url(ref) or ref.get("value")
                raise ConsentVidError(
                    f"the records were deleted, but deleting the bytes failed ({_safe(e)}). "
                    f"They may still be public at {_safe(where)}: delete them manually."
                ) from e
    elif storage.public_url(ref):
        how = (
            "pass --delete-bytes to remove them"
            if ref.get("kind") in storage.DELETABLE_KINDS
            else storage.manual_removal(ref)
        )
        outcome.bytes_note = f"the bytes are still publicly reachable at {storage.public_url(ref)}; {how}"
        _warn(outcome.bytes_note)
    return outcome
