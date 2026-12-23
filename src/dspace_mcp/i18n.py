# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 IPLweb Michał Pasternak
"""User-visible strings of the browser pages (consent, login, upload), in Polish
and English. The language comes from ?lang=, then the language cookie, then the
browser's Accept-Language; the configured default (MCP_DEFAULT_LANGUAGE, English
unless set) if nothing matches.

Strings are HTML-safe templates: placeholders are filled with already escaped
values by the caller (pages.py), the strings themselves may contain markup.
"""

from typing import Any

LANGUAGES = ("pl", "en")
DEFAULT = "en"
COOKIE = "dspace_mcp_lang"

CATALOG: dict[str, dict[str, str]] = {
    "pl": {
        "lang_name": "Polski",
        "switch": "English",
        "error_title": "Błąd",
        "invalid_request": "<h1>Nieprawidłowe żądanie</h1><p>Odśwież stronę i spróbuj ponownie.</p>",
        "expired_title": "Żądanie wygasło",
        "expired": "<h1>To żądanie autoryzacji wygasło</h1><p>Rozpocznij łączenie ponownie w swoim kliencie AI.</p>",
        "bad_credentials": "DSpace nie przyjął tego adresu e-mail i hasła.",
        "dspace_down": "DSpace jest niedostępny. Spróbuj ponownie później.",
        "too_many_attempts": "Zbyt wiele nieudanych prób logowania. Spróbuj ponownie za {minutes} min "
        "albo zaloguj się przez stronę DSpace.",
        "session_ended": "Twoja sesja DSpace wygasła. Zaloguj się ponownie.",
        "authorize_title": "Autoryzacja",
        "consent_h1": "Zezwolić aplikacji {client} na dostęp do DSpace?",
        "consent_who": "<b>{client}</b> (przekierowuje do <code>{host}</code>) prosi o dostęp do DSpace "
        "jako <b>{name}</b> &lt;{email}&gt;.",
        "consent_scope": "Zakres dostępu:",
        "scope_read": "<b>Tylko odczyt</b> – wyszukiwanie i przeglądanie tego, co widzisz w DSpace.",
        "scope_write": "<b>Odczyt i zapis</b> – także zmiany metadanych i nowe zgłoszenia w Twoim imieniu. "
        "Każda zmiana jest najpierw pokazywana do zatwierdzenia i zapisywana w historii.",
        "scope_write_unavailable": "Ten klient nie prosi o prawo zapisu, możliwy jest tylko odczyt.",
        "consent_revoke": "Dostęp możesz cofnąć w kliencie; kończy się też po wylogowaniu z DSpace.",
        "allow": "Zezwól",
        "deny": "Odmów",
        "not_you": "To nie Ty? <a href=\"{logout}\" target=\"_blank\" rel=\"noopener\">Wyloguj się z DSpace</a>, "
        "a potem odśwież tę stronę.",
        "login_h1": "Zaloguj się, aby połączyć {client} z DSpace",
        "login_ui": "Zaloguj się do DSpace w nowej karcie, a potem wróć tutaj i kontynuuj.",
        "login_ui_button": "Zaloguj się do DSpace",
        "login_continue": "Zalogowałem się, kontynuuj",
        "login_form_intro": "Albo zaloguj się tutaj adresem e-mail i hasłem DSpace:",
        "email": "E-mail",
        "password": "Hasło",
        "login": "Zaloguj",
        "second_h1": "Drugi krok logowania",
        "second_code_app": "Kod z aplikacji",
        "second_code_app_hint": "Sześć cyfr z aplikacji w telefonie albo jeden z kodów zapasowych.",
        "second_code_recovery": "Kod zapasowy",
        "second_code_recovery_hint": "Jeden z kodów zapisanych przy włączaniu logowania dwuskładnikowego.",
        "second_key_intro": "Włóż klucz sprzętowy i dotknij go, gdy zacznie migać.",
        "second_key": "Użyj klucza sprzętowego",
        "second_key_failed": "Klucz nie odpowiedział albo nie należy do tego konta. Spróbuj ponownie lub użyj kodu.",
        "second_key_unsupported": "Ta przeglądarka nie obsługuje kluczy sprzętowych na tej stronie. Użyj kodu.",
        "second_key_noscript": "Klucz sprzętowy wymaga JavaScriptu. Włącz go albo wpisz kod.",
        "second_or": "albo",
        "second_invalid": "Kod lub klucz nie został przyjęty. Kod działa raz: poczekaj na następny i spróbuj ponownie.",
        "second_locked": "Zbyt wiele błędnych kodów. Przez 15 minut kody nie są przyjmowane.",
        "second_expired": "Drugi krok logowania trwał zbyt długo. Zaloguj się ponownie.",
        "second_restart": "Zacznij logowanie od nowa",
        "upload_title": "Przesyłanie pliku",
        "upload_h1": "Prześlij plik do nowego zgłoszenia",
        "upload_intro": "Asystent AI ({client}) przygotowuje zgłoszenie w DSpace w imieniu <b>{name}</b>. "
        "Przeciągnij plik na pole poniżej albo wybierz go z dysku. Limit: {limit}.",
        "upload_expires": "Link jest ważny do {time} i działa dla jednego pliku (ponowne przesłanie zastępuje plik).",
        "upload_file": "Plik",
        "upload_button": "Prześlij",
        "upload_done_title": "Plik przesłany",
        "upload_done": "<h1>Plik przesłany</h1><p><b>{name}</b> ({size}) czeka na asystenta. "
        "Wróć do rozmowy i napisz, że plik jest przesłany.</p>",
        "upload_gone": "<h1>Link nieważny</h1><p>Ten link do przesyłania wygasł albo został już wykorzystany. "
        "Poproś asystenta o nowy.</p>",
        "upload_no_file": "Nie wybrano pliku.",
        "upload_too_large": "Plik jest za duży (limit {limit}).",
    },
    "en": {
        "lang_name": "English",
        "switch": "Polski",
        "error_title": "Error",
        "invalid_request": "<h1>Invalid request</h1><p>Reload the page and try again.</p>",
        "expired_title": "Request expired",
        "expired": "<h1>This authorization request has expired</h1><p>Start the connection again from your AI client.</p>",
        "bad_credentials": "DSpace did not accept this e-mail and password.",
        "dspace_down": "DSpace is not reachable. Try again later.",
        "too_many_attempts": "Too many failed login attempts. Try again in {minutes} min "
        "or log in through the DSpace website.",
        "session_ended": "Your DSpace session has ended. Log in again.",
        "authorize_title": "Authorize access",
        "consent_h1": "Allow {client} to access DSpace?",
        "consent_who": "<b>{client}</b> (redirects to <code>{host}</code>) asks to use DSpace "
        "as <b>{name}</b> &lt;{email}&gt;.",
        "consent_scope": "Access:",
        "scope_read": "<b>Read only</b> – search and read what you can see in DSpace.",
        "scope_write": "<b>Read and write</b> – also edit metadata and make new submissions on your behalf. "
        "Every change is shown to you for approval first and recorded in a history log.",
        "scope_write_unavailable": "This client does not ask for write access; read only.",
        "consent_revoke": "You can revoke the access in the client; it also ends when you log out of DSpace.",
        "allow": "Allow",
        "deny": "Deny",
        "not_you": "Not you? <a href=\"{logout}\" target=\"_blank\" rel=\"noopener\">Log out of DSpace</a>, "
        "then reload this page.",
        "login_h1": "Log in to connect {client} to DSpace",
        "login_ui": "Log in to DSpace in a new tab, then come back here and continue.",
        "login_ui_button": "Log in to DSpace",
        "login_continue": "I have logged in, continue",
        "login_form_intro": "Or log in here with your DSpace e-mail and password:",
        "email": "E-mail",
        "password": "Password",
        "login": "Log in",
        "second_h1": "Second login step",
        "second_code_app": "Code from the authenticator app",
        "second_code_app_hint": "Six digits from the app on your phone, or one of your recovery codes.",
        "second_code_recovery": "Recovery code",
        "second_code_recovery_hint": "One of the codes you saved when you turned on the two-factor login.",
        "second_key_intro": "Insert your security key and touch it when it blinks.",
        "second_key": "Use the security key",
        "second_key_failed": "The security key did not answer, or it does not belong to this account. Try again or use a code.",
        "second_key_unsupported": "This browser cannot use security keys on this page. Use a code.",
        "second_key_noscript": "A security key needs JavaScript. Turn it on, or enter a code.",
        "second_or": "or",
        "second_invalid": "The code or the security key was not accepted. A code works once: wait for the next one and try again.",
        "second_locked": "Too many wrong codes. Codes are refused for 15 minutes.",
        "second_expired": "The second login step took too long. Log in again.",
        "second_restart": "Start the login again",
        "upload_title": "Upload a file",
        "upload_h1": "Upload a file for a new submission",
        "upload_intro": "An AI assistant ({client}) is preparing a DSpace submission on behalf of <b>{name}</b>. "
        "Drag the file onto the field below or choose it. Limit: {limit}.",
        "upload_expires": "The link is valid until {time} and takes one file (uploading again replaces it).",
        "upload_file": "File",
        "upload_button": "Upload",
        "upload_done_title": "File uploaded",
        "upload_done": "<h1>File uploaded</h1><p><b>{name}</b> ({size}) is waiting for the assistant. "
        "Go back to the conversation and say the file is uploaded.</p>",
        "upload_gone": "<h1>Link not valid</h1><p>This upload link has expired or was already used. "
        "Ask the assistant for a new one.</p>",
        "upload_no_file": "No file chosen.",
        "upload_too_large": "The file is too large (limit {limit}).",
    },
}


def negotiate(accept_language: str | None, explicit: str | None = None, cookie: str | None = None,
              default: str = DEFAULT) -> str:
    """Pick "pl" or "en": explicit choice, then cookie, then Accept-Language by q-value, then `default`."""
    for choice in (explicit, cookie):
        if choice in LANGUAGES:
            return choice
    best, best_q = None, 0.0
    for part in (accept_language or "").split(","):
        bits = part.strip().split(";")
        tag = bits[0].strip().lower().split("-")[0]
        q = 1.0
        for b in bits[1:]:
            b = b.strip()
            if b.startswith("q="):
                try:
                    q = float(b[2:])
                except ValueError:
                    q = 0.0
        if tag in LANGUAGES and q > best_q:
            best, best_q = tag, q
    return best or (default if default in LANGUAGES else DEFAULT)


def t(lang: str, key: str, **values: Any) -> str:
    text = CATALOG.get(lang, CATALOG[DEFAULT]).get(key) or CATALOG[DEFAULT][key]
    return text.format(**values) if values else text


def other(lang: str) -> str:
    return "en" if lang == "pl" else "pl"


def human_size(n: int) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return f"{n} B"
