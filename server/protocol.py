"""Shared FTP protocol constants (RFC 959 response codes used here).

This is intentionally a small subset -- only the codes the baseline
server (spec section 5.1) actually sends. Extend it if you add
commands.
"""

CRLF = "\r\n"

R_150_OPENING_DATA = 150
R_200_OK = 200
R_215_SYSTEM_TYPE = 215
R_220_WELCOME = 220
R_221_GOODBYE = 221
R_226_TRANSFER_COMPLETE = 226
R_426_CONN_CLOSED_TRANSFER_ABORTED = 426
R_227_PASSIVE_MODE = 227
R_230_LOGGED_IN = 230
R_250_FILE_ACTION_OK = 250
R_257_PATHNAME_CREATED = 257
R_331_NEED_PASSWORD = 331
R_421_SERVICE_NOT_AVAILABLE = 421
R_425_CANT_OPEN_DATA_CONN = 425
R_500_SYNTAX_ERROR = 500
R_501_SYNTAX_ERROR_PARAMS = 501
R_502_NOT_IMPLEMENTED = 502
R_503_BAD_SEQUENCE = 503
R_504_NOT_IMPLEMENTED_FOR_PARAM = 504
R_530_NOT_LOGGED_IN = 530
R_550_FILE_UNAVAILABLE = 550


def reply(code: int, message: str) -> str:
    """Format a single-line FTP reply (RFC 959 ch. 4 form)."""
    return f"{code} {message}{CRLF}"
