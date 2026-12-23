// =========================================================================
// AVVIOPC 3.0 - SECURE BACKEND (Google Apps Script)
// -------------------------------------------------------------------------
// Server-side field encryption (AES + HMAC), session authentication,
// operator login, print queue, Microsoft OAuth and OCR.
//
// Requirements:
//   - Apps Script library "cCryptoGS" (AES) added to the project.
//   - HTML file "print_template" in the project.
//   - Sheets: AVVIOPC_DATA, OPERATORS, CONFIG_SOFTWARE
//     (AUDIT_LOG is created automatically).
//
// SECTIONS
//    1. Configuration
//    2. Secrets management
//    3. Errors and responses
//    4. Security utilities
//    5. Field encryption
//    6. Sessions
//    7. Request routing (doGet / doPost)
//    8. Handlers: authentication
//    9. Handlers: records
//   10. Handlers: PowerShell provisioning
//   11. Handlers: print queue
//   12. Handlers: Microsoft OAuth
//   13. Handlers: OCR
//   14. Spreadsheet admin tools (custom menu)
// =========================================================================


// =========================================================================
// 1. CONFIGURATION
// =========================================================================

const SHEET_DATA = 'AVVIOPC_DATA';
const SHEET_OPERATORS = 'OPERATORS';
const SHEET_SOFTWARE_CONFIG = 'CONFIG_SOFTWARE';
const SHEET_AUDIT_LOG = 'AUDIT_LOG';
const PRINT_TEMPLATE_FILE = 'print_template';

const TIMEZONE = 'Europe/Rome';
const LOGO_BASE_URL = 'https://avviopcpro.github.io/data-importer/logos/';

// Column indexes (0-based) of the AVVIOPC_DATA sheet.
const DATA_COL = {
  TIMESTAMP: 0,
  OPERATOR_ID: 1,
  STORE_ID: 2,
  PC_SERIAL: 3,
  LOCAL_ACCOUNT: 4,      // encrypted
  OFFICE_SUITE: 5,
  OFFICE_KEY: 6,         // encrypted
  ANTIVIRUS: 7,
  ANTIVIRUS_KEY: 8,      // encrypted
  CYBER: 9,
  MS_ACCOUNT: 10,        // encrypted
  MS_PASSWORD: 11,       // encrypted
  WINDOWS_UPDATE: 12,
  PRINT_STATUS: 13,
  ARMED_UNTIL: 14,       // epoch milliseconds; provisioning is allowed only before this instant
  ARM_ATTEMPTS_LEFT: 15, // deliveries still allowed while the serial is armed
  MS_PASSWORD_SET_AT: 16, // epoch milliseconds of the last time the Microsoft password was written
  JOB_DONE_AT: 17        // epoch milliseconds of the end of the installation, while the row waits for its print
};
const DATA_COLUMN_COUNT = 18;
const DATA_HEADER_ARMED_UNTIL = 'ARMED_UNTIL';
const DATA_HEADER_ARM_ATTEMPTS = 'ARM_ATTEMPTS_LEFT';
const DATA_HEADER_MS_PASSWORD_SET_AT = 'MS_PASSWORD_SET_AT';
const DATA_HEADER_JOB_DONE_AT = 'JOB_DONE_AT';

// Customer data lives only as long as the job (decided 2026-12-23): the row is deleted when phase 3 of the
// USB stick reports the end of the installation AND the print daemon has confirmed the paper report, which
// from then on is the only copy. No automatic restore afterwards: a PC that comes back is registered again.
// Jobs never finished (customer who gives up, PC that never sent the signal) are deleted by the nightly job
// after UNFINISHED_JOB_RETENTION_DAYS without activity, once the Script Property JOB_EXPIRY_ENABLED is
// "true". Turning it on also deletes, the first night, every older record kept under the previous rule.
const UNFINISHED_JOB_RETENTION_DAYS = 7;
const JOB_STATE = { DELETED: 'deleted', WAITING_PRINT: 'waiting_print', HOLD: 'hold', NOT_FOUND: 'not_found', TEST_VM: 'test_vm' };
// Outcomes sent by phase 3: finished, or on hold (manual work left, the deferred cleanup reports the end)
const JOB_OUTCOMES_DONE = ['OK', 'ISSUES'];
const JOB_OUTCOME_HOLD = 'HOLD';

// Customer Microsoft password retention (decided 2026-12-06): the password is kept
// MS_PASSWORD_RETENTION_DAYS after it was last written, then the nightly job replaces it with
// a marker "purged:<ISO date>". The rest of the record stays RETENTION_MONTHS.
// A PC restored after that gets msa_password_status "purged": the USB stick must show a
// blocking screen (type the password from the customer, or continue with a local account only).
// The job runs only when the Script Property MS_PASSWORD_PURGE_ENABLED is "true": turn it on
// after the USB stick version that handles "purged" is in every store.
const MS_PASSWORD_RETENTION_DAYS = 30;
const MS_PASSWORD_PURGED_PREFIX = 'purged:';
const MS_PASSWORD_STATUS = { PRESENT: 'present', PURGED: 'purged', EMPTY: 'empty' };

// Serial arming: PowerShell can fetch the credentials of a PC only while its
// serial is armed. Registering a PC arms it; "Prepara ripristino" re-arms it.
const ARM_HOURS_ON_REGISTRATION = 24;
const ARM_HOURS_ON_RESTORE = 2;
const ARM_MAX_DELIVERIES = 3;
// Test VM only (VMware Workstation on the developer PC): always armed and never consumed,
// so automated test runs need no "Prepara ripristino". Still requires POWERSHELL_API_KEY.
// Normalized form (see normalizeSerial). Never add a real customer PC here.
const TEST_VM_SERIALS = ['VMWARE-564D16E9C20EA58E-0AB3AACEEB692847'];
const ENCRYPTED_DATA_COLUMNS = [
  DATA_COL.LOCAL_ACCOUNT,
  DATA_COL.OFFICE_KEY,
  DATA_COL.ANTIVIRUS_KEY,
  DATA_COL.MS_ACCOUNT,
  DATA_COL.MS_PASSWORD
];

// Column indexes (0-based) of the OPERATORS sheet.
const OPERATOR_COL = {
  ID: 0,
  FIRST_NAME: 1,
  LAST_NAME: 2,
  PIN_HASH: 3,
  STORE_ID: 4,
  STATUS: 5
};

const PRINT_STATUS = {
  PENDING: 'TO PRINT',
  IN_PROGRESS: 'PRINTING',
  DONE: 'PRINTED'
};

// If true, the daemon must call "confirm_print_jobs" after printing.
// Jobs not confirmed within PRINT_CLAIM_SECONDS are delivered again.
// If false (legacy behaviour), jobs are marked PRINTED as soon as delivered.
// Must stay true: a finished job is deleted as soon as it is PRINTED (see JOB_DONE_AT), so PRINTED has to
// mean "printed", not "delivered". Every daemon released since v2026.12.06.1349 sends the confirmation.
const PRINT_REQUIRES_CONFIRMATION = true;
const PRINT_CLAIM_SECONDS = 300;

const SESSION_TTL_SECONDS = 21600;      // CacheService hard limit: 6 hours
// Customer records are kept this long (re-provisioning, license recovery),
// then deleted by purgeExpiredRecords(). Superseded by UNFINISHED_JOB_RETENTION_DAYS once JOB_EXPIRY_ENABLED is on.
const RETENTION_MONTHS = 24;
// AUDIT_LOG rows are kept this many days. 90 days, not less: after a data breach the Garante must be told
// within 72 hours which customers were involved, and an access found weeks later must still leave a trace.
const AUDIT_LOG_RETENTION_DAYS = 90;
// Provisioning logs uploaded by the PCs (Drive folder PROVISIONING_LOG_FOLDER) are kept this many days.
const PROVISIONING_LOG_RETENTION_DAYS = 90;
const PROVISIONING_LOG_FOLDER = 'AvvioPC_Logs';
const PROVISIONING_LOG_MAX_FILES = 20;
const PROVISIONING_LOG_MAX_BYTES = 2 * 1024 * 1024;   // per upload, decoded
const LOGIN_MAX_FAILURES = 5;
const LOGIN_LOCKOUT_SECONDS = 900;      // 15 minutes
// Second, longer lock: an attacker who waits out the 15-minute lock gets at most this many tries per 6 hours
const LOGIN_LONG_MAX_FAILURES = 15;
const LOGIN_LONG_WINDOW_SECONDS = 21600; // 6 hours (CacheService maximum)
// Wrong PINs of all operators together in one hour that trigger an alert to the developer (ntfy)
const LOGIN_ALERT_FAILURES_PER_HOUR = 20;
// Provisioning log uploads (POWERSHELL_API_KEY ships on every USB stick, so these caps bound what a lost
// stick can do to the Drive quota): bytes per day in total, uploads per serial per day, and uploads per day
// for serials not in AVVIOPC_DATA (a PC whose registration was forgotten still gets its logs analysed).
const PROVISIONING_LOG_DAILY_MAX_BYTES = 50 * 1024 * 1024;
const PROVISIONING_LOG_MAX_UPLOADS_PER_SERIAL = 5;
const PROVISIONING_LOG_MAX_UNKNOWN_UPLOADS = 10;
const LOCK_TIMEOUT_MS = 10000;
const MAX_REQUEST_BODY_LENGTH = 5000000;

const ENCRYPTION_PREFIX = 'v2:';        // format: v2:<ciphertext>:<hmac>

const OCR_MONTHLY_SAFE_LIMIT = 900;
const OCR_MAX_IMAGE_LENGTH = 4000000;

const SERIAL_PATTERN = /^[A-Z0-9][A-Z0-9 ._\-\/]{2,63}$/;
const STORE_ID_PATTERN = /^[A-Za-z0-9][A-Za-z0-9_\-]{0,31}$/;
const OPERATOR_ID_PATTERN = /^[A-Za-z0-9][A-Za-z0-9_.\-]{0,31}$/;
const UUID_PATTERN = /^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i;
const FORMULA_PREFIX_PATTERN = /^[=+\-@\t\r]/;

const ANTIVIRUS_PROFILES = {
  unevdi: { slot: '10A', logo: 'logo_unevdi.png', showKey: false },
  norton: { slot: '10B', logo: 'logo_norton.png', showKey: true },
  mcafee: { slot: '10C', logo: 'logo_mcafee.png', showKey: true }
};
const DEFAULT_ANTIVIRUS_SLOT = '10D';
const DEFAULT_ANTIVIRUS_LOGO = 'logo_defender.png';

// User-facing messages (Italian).
const MSG = {
  UNAUTHORIZED: 'Accesso non autorizzato.',
  INVALID_CREDENTIALS: 'ID operatore o PIN non validi.',
  SESSION_EXPIRED: 'Sessione scaduta. Effettua di nuovo il login.',
  INVALID_REQUEST: 'Richiesta non valida.',
  INVALID_ACTION: 'Azione non valida.',
  TOO_MANY_REQUESTS: 'Troppe richieste. Riprova tra qualche istante.',
  SERVER_BUSY: 'Server occupato. Riprova tra qualche secondo.',
  GENERIC_ERROR: 'Si è verificato un errore di sistema. Riprova più tardi.'
};


// =========================================================================
// 2. SECRETS MANAGEMENT
// =========================================================================
// Secrets live ONLY in Script Properties (Project Settings), never in code.

const AUTO_GENERATED_SECRETS = [
  'APP_API_KEY',          // web client (GitHub Pages)
  'POWERSHELL_API_KEY',   // PowerShell provisioning
  'PRINT_DAEMON_KEY',     // print daemon, legacy key shared by every store (see section 11)
  'PRINT_DAEMON_MASTER_KEY', // derives the per-store daemon keys; never leaves Script Properties
  'STICK_MASTER_KEY',     // derives the per-store USB stick keys; never leaves Script Properties
  'ENCRYPTION_KEY',       // AES key for sheet fields
  'MAC_KEY',              // HMAC key for ciphertext integrity
  'PIN_PEPPER',           // secret pepper for PIN hashes
  'LOG_READER_KEY'        // read access to the provisioning logs (developer PC only, never on the USB stick)
];

const MANUAL_SECRETS = [
  'MS_CLIENT_ID',
  'MS_CLIENT_SECRET',
  'VISION_API_KEY',
  'APP_URL'
];

/**
 * Run ONCE from the editor. Creates any missing random secret and reports
 * which manual secrets are still missing. Never overwrites existing values
 * and never prints secret values to the log.
 */
function initializeSecrets() {
  const props = PropertiesService.getScriptProperties();
  const generated = [];

  AUTO_GENERATED_SECRETS.forEach(function (name) {
    if (!props.getProperty(name)) {
      props.setProperty(name, generateRandomSecret());
      generated.push(name);
    }
  });

  const missing = MANUAL_SECRETS.filter(function (name) {
    return !props.getProperty(name);
  });

  console.log('Generated secrets: ' + (generated.join(', ') || 'none'));
  console.log('Missing manual secrets (set them in Project Settings): ' +
    (missing.join(', ') || 'none'));
}

function generateRandomSecret() {
  return (Utilities.getUuid() + Utilities.getUuid() + Utilities.getUuid())
    .replace(/-/g, '');
}

function getSecret(name) {
  return PropertiesService.getScriptProperties().getProperty(name);
}

function getRequiredSecret(name) {
  const value = getSecret(name);
  if (!value) {
    throw new Error('Missing required secret: ' + name);
  }
  return value;
}


// =========================================================================
// 3. ERRORS AND RESPONSES
// =========================================================================

/** Error whose message is safe to show to the end user. */
class AppError extends Error {}

function successResponse(data) {
  return ContentService
    .createTextOutput(JSON.stringify(Object.assign({ status: 'success' }, data)))
    .setMimeType(ContentService.MimeType.JSON);
}

function errorResponse(error) {
  const isUserError = error instanceof AppError;
  if (!isUserError) {
    console.error('SERVER ERROR: ' + (error && error.stack ? error.stack : error));
  }
  return ContentService
    .createTextOutput(JSON.stringify({
      status: 'error',
      message: isUserError ? error.message : MSG.GENERIC_ERROR
    }))
    .setMimeType(ContentService.MimeType.JSON);
}

function buildHtmlMessage(message, isSuccess) {
  const color = isSuccess ? 'green' : 'red';
  return HtmlService.createHtmlOutput(
    '<h3 style="color:' + color + ';text-align:center;margin-top:50px;">' +
    message + '</h3>'
  );
}


// =========================================================================
// 4. SECURITY UTILITIES
// =========================================================================

/** Constant-time string comparison. */
function constantTimeEquals(a, b) {
  const left = String(a);
  const right = String(b);
  let diff = left.length ^ right.length;
  const length = Math.max(left.length, right.length);
  for (let i = 0; i < length; i++) {
    diff |= (left.charCodeAt(i) || 0) ^ (right.charCodeAt(i) || 0);
  }
  return diff === 0;
}

/** Checks a client-supplied key against a stored secret. Fails if secret is unset. */
function isValidKey(candidate, secretName) {
  const secret = getSecret(secretName);
  if (!secret || typeof candidate !== 'string' || candidate === '') {
    return false;
  }
  return constantTimeEquals(candidate, secret);
}

function bytesToHex(bytes) {
  return bytes.map(function (b) {
    return ('0' + (b & 0xFF).toString(16)).slice(-2);
  }).join('');
}

function computeHmacHex(message, key) {
  return bytesToHex(Utilities.computeHmacSha256Signature(message, key));
}

function escapeHtml(value) {
  return String(value === undefined || value === null ? '' : value)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

// ---- Input validation ---------------------------------------------------

function normalizeSerial(value) {
  const serial = String(value === undefined || value === null ? '' : value)
    .trim()
    .toUpperCase();
  if (!SERIAL_PATTERN.test(serial)) {
    throw new AppError('Numero seriale non valido.');
  }
  return serial;
}

function normalizeStoreId(value) {
  const storeId = String(value === undefined || value === null ? '' : value).trim();
  if (!STORE_ID_PATTERN.test(storeId)) {
    throw new AppError('ID negozio non valido.');
  }
  return storeId;
}

/** Returns null (instead of throwing) so login can answer with a generic error. */
function normalizeOperatorId(value) {
  const operatorId = String(value === undefined || value === null ? '' : value).trim();
  return OPERATOR_ID_PATTERN.test(operatorId) ? operatorId : null;
}

/** Plain text stored unencrypted in the sheet: rejects formula-injection prefixes. */
function normalizeText(value, label, maxLength) {
  const text = String(value === undefined || value === null ? '' : value).trim();
  if (text.length > maxLength) {
    throw new AppError('Il campo "' + label + '" è troppo lungo.');
  }
  if (FORMULA_PREFIX_PATTERN.test(text)) {
    throw new AppError('Il campo "' + label + '" contiene caratteri non validi.');
  }
  return text;
}

/** Secret text (stored encrypted): preserved as typed, only length-checked. */
function normalizeSecretText(value, label, maxLength) {
  const text = String(value === undefined || value === null ? '' : value);
  if (text.length > maxLength) {
    throw new AppError('Il campo "' + label + '" è troppo lungo.');
  }
  return text;
}

// ---- Rate limiting ------------------------------------------------------
// Apps Script exposes no client IP, so buckets are keyed by server-trusted
// values only (action name or authenticated operator ID), never by
// attacker-controlled input. Counters are approximate (no locking).

function enforceRateLimit(bucket, maxRequests, windowSeconds) {
  const cache = CacheService.getScriptCache();
  const key = 'rl_' + bucket;
  const now = Date.now();

  let entry = null;
  try {
    entry = JSON.parse(cache.get(key));
  } catch (error) {
    entry = null;
  }

  if (!entry || now - entry.start >= windowSeconds * 1000) {
    entry = { start: now, count: 0 };
  }
  if (entry.count >= maxRequests) {
    throw new AppError(MSG.TOO_MANY_REQUESTS);
  }

  entry.count++;
  cache.put(key, JSON.stringify(entry), windowSeconds);
}

// ---- Locking ------------------------------------------------------------

function withScriptLock(callback) {
  const lock = LockService.getScriptLock();
  if (!lock.tryLock(LOCK_TIMEOUT_MS)) {
    throw new AppError(MSG.SERVER_BUSY);
  }
  try {
    return callback();
  } finally {
    lock.releaseLock();
  }
}

// ---- Sheets and audit ---------------------------------------------------

function getSheetOrThrow(name) {
  const sheet = SpreadsheetApp.getActiveSpreadsheet().getSheetByName(name);
  if (!sheet) {
    throw new Error('Sheet not found: ' + name);
  }
  return sheet;
}

/** Appends one audit line. Never logs secrets. Never breaks the request. */
function writeAuditLog(actor, action, target, outcome) {
  try {
    const spreadsheet = SpreadsheetApp.getActiveSpreadsheet();
    let sheet = spreadsheet.getSheetByName(SHEET_AUDIT_LOG);
    if (!sheet) {
      sheet = spreadsheet.insertSheet(SHEET_AUDIT_LOG);
      sheet.appendRow(['TIMESTAMP', 'ACTOR', 'ACTION', 'TARGET', 'OUTCOME']);
    }
    sheet.appendRow([new Date(), String(actor), String(action), String(target), String(outcome)]);
  } catch (error) {
    console.error('Audit log failure: ' + error);
  }
}

// Writes an audit row at most once per ttlSeconds for the same key. Used for events that a polling client
// (the print daemon) can repeat every few seconds, such as a wrong key, so they cannot flood the sheet.
function writeAuditLogThrottled(throttleKey, ttlSeconds, actor, action, target, outcome) {
  const cache = CacheService.getScriptCache();
  const cacheKey = 'audit_throttle:' + throttleKey;
  if (cache.get(cacheKey)) {
    return;
  }
  cache.put(cacheKey, '1', ttlSeconds);
  writeAuditLog(actor, action, target, outcome);
}

// ---- Security alerts ----------------------------------------------------
// Push notification to the developer through ntfy (https://ntfy.sh), the same service Prince already
// uses. Optional: without the Script Property NTFY_TOPIC nothing is sent. Uses UrlFetchApp, already
// authorized for the other calls, so no new permission is needed. The same alert is sent at most once
// per throttle window. Never contains customer data. Never breaks the request.
function sendSecurityAlert(throttleKey, ttlSeconds, message) {
  try {
    const topic = PropertiesService.getScriptProperties().getProperty('NTFY_TOPIC');
    if (!topic || !/^[A-Za-z0-9_\-]{1,64}$/.test(topic)) {
      return;
    }
    const cache = CacheService.getScriptCache();
    const cacheKey = 'alert_throttle:' + throttleKey;
    if (cache.get(cacheKey)) {
      return;
    }
    cache.put(cacheKey, '1', ttlSeconds);
    UrlFetchApp.fetch('https://ntfy.sh/' + topic, {
      method: 'post',
      muteHttpExceptions: true,
      headers: { Title: 'AvvioPC Pro: allarme sicurezza', Priority: 'high', Tags: 'warning' },
      payload: String(message).slice(0, 500)
    });
    writeAuditLog('system', 'security_alert', throttleKey, 'SENT');
  } catch (error) {
    console.error('Security alert failure: ' + error);
  }
}

// Approximate counter in the script cache (no locking, like enforceRateLimit). Returns the new value.
function incrementCacheCounter(key, ttlSeconds) {
  const cache = CacheService.getScriptCache();
  const value = parseInt(cache.get(key) || '0', 10) + 1;
  cache.put(key, String(value), ttlSeconds);
  return value;
}

function hashPin(pin, operatorId) {
  return computeHmacHex(operatorId + ':' + pin, getRequiredSecret('PIN_PEPPER'));
}

function findRecordRow(data, normalizedSerial) {
  for (let i = data.length - 1; i > 0; i--) {
    if (String(data[i][DATA_COL.PC_SERIAL]).trim().toUpperCase() === normalizedSerial) {
      return i;
    }
  }
  return -1;
}


// =========================================================================
// 5. FIELD ENCRYPTION
// =========================================================================
// Stored format: "v2:<AES ciphertext>:<HMAC-SHA256 of ciphertext>".
// Values without the prefix are legacy data and are read in compatibility
// mode until upgradeEncryptionFormat() is run.

let cachedCryptoKeys = null;

function loadCryptoKeys() {
  if (!cachedCryptoKeys) {
    cachedCryptoKeys = {
      encryptionKey: getRequiredSecret('ENCRYPTION_KEY'),
      macKey: getRequiredSecret('MAC_KEY')
    };
  }
  return cachedCryptoKeys;
}

function createCipher(encryptionKey) {
  return new cCryptoGS.Cipher(encryptionKey, 'AES');
}

function computeMac(cipherText, macKey) {
  return computeHmacHex(cipherText, macKey);
}

function encryptField(plainText, keys) {
  if (!plainText) {
    return '';
  }
  const activeKeys = keys || loadCryptoKeys();
  const cipherText = createCipher(activeKeys.encryptionKey).encrypt(String(plainText));
  return ENCRYPTION_PREFIX + cipherText + ':' + computeMac(cipherText, activeKeys.macKey);
}

function decryptField(storedValue, keys) {
  if (!storedValue) {
    return '';
  }
  const activeKeys = keys || loadCryptoKeys();
  const value = String(storedValue);

  if (value.indexOf(ENCRYPTION_PREFIX) === 0) {
    const parts = value.slice(ENCRYPTION_PREFIX.length).split(':');
    const isIntact = parts.length === 2 &&
      constantTimeEquals(parts[1], computeMac(parts[0], activeKeys.macKey));
    if (!isIntact) {
      throw new Error('Integrity check failed for an encrypted field.');
    }
    return createCipher(activeKeys.encryptionKey).decrypt(parts[0]);
  }

  // Legacy value (no prefix): try to decrypt, otherwise treat as plain text.
  try {
    const decrypted = createCipher(activeKeys.encryptionKey).decrypt(value);
    if (decrypted) {
      return decrypted;
    }
  } catch (error) {
    // Fall through to the legacy plain-text case.
  }
  console.warn('Legacy non-encrypted value detected. Run upgradeEncryptionFormat().');
  return value;
}

/**
 * Re-encrypts every encrypted column of AVVIOPC_DATA.
 * rotateKeys = false: upgrades legacy values to the v2 format (same keys).
 * rotateKeys = true:  also generates NEW encryption and MAC keys.
 * Properties are updated only after all columns have been written.
 * MAKE A COPY OF THE SPREADSHEET BEFORE RUNNING.
 */
function reencryptAllRecords(rotateKeys) {
  return withScriptLock(function () {
    const sheet = getSheetOrThrow(SHEET_DATA);
    const lastRow = sheet.getLastRow();
    if (lastRow < 2) {
      return 0;
    }

    const currentKeys = loadCryptoKeys();
    const targetKeys = rotateKeys
      ? { encryptionKey: generateRandomSecret(), macKey: generateRandomSecret() }
      : currentKeys;
    const rowCount = lastRow - 1;

    // Compute everything in memory first, then write.
    const newColumns = ENCRYPTED_DATA_COLUMNS.map(function (columnIndex) {
      const range = sheet.getRange(2, columnIndex + 1, rowCount, 1);
      const converted = range.getValues().map(function (row) {
        if (isPurgedPasswordMarker(row[0])) {
          return [row[0]];   // plain marker, not a secret: kept as it is
        }
        return [encryptField(decryptField(row[0], currentKeys), targetKeys)];
      });
      return { range: range, values: converted };
    });

    newColumns.forEach(function (column) {
      column.range.setValues(column.values);
    });

    if (rotateKeys) {
      PropertiesService.getScriptProperties().setProperties({
        ENCRYPTION_KEY: targetKeys.encryptionKey,
        MAC_KEY: targetKeys.macKey
      });
      cachedCryptoKeys = null;
    }
    return rowCount;
  });
}

function upgradeEncryptionFormat() {
  return reencryptAllRecords(false);
}

function rotateEncryptionKeys() {
  return reencryptAllRecords(true);
}

// ---- Microsoft password retention ----------------------------------------

function isPurgedPasswordMarker(value) {
  return String(value || '').indexOf(MS_PASSWORD_PURGED_PREFIX) === 0;
}

/** Returns { value, status, purgedOn } for the Microsoft password of a data row. */
function readMsPassword(row, keys) {
  const stored = row[DATA_COL.MS_PASSWORD];
  if (isPurgedPasswordMarker(stored)) {
    return {
      value: '',
      status: MS_PASSWORD_STATUS.PURGED,
      purgedOn: String(stored).slice(MS_PASSWORD_PURGED_PREFIX.length)
    };
  }
  const value = decryptField(stored, keys);
  return { value: value, status: value ? MS_PASSWORD_STATUS.PRESENT : MS_PASSWORD_STATUS.EMPTY, purgedOn: '' };
}

/** Epoch ms of the last password write; rows older than the column fall back to TIMESTAMP. */
function getMsPasswordSetAt(row) {
  const setAt = Number(row[DATA_COL.MS_PASSWORD_SET_AT]);
  if (setAt > 0) {
    return setAt;
  }
  const created = new Date(row[DATA_COL.TIMESTAMP]).getTime();
  return isNaN(created) ? 0 : created;
}

function isMsPasswordPurgeEnabled() {
  return getSecret('MS_PASSWORD_PURGE_ENABLED') === 'true';
}

/**
 * Replaces with a dated marker every Microsoft password written more than
 * MS_PASSWORD_RETENTION_DAYS ago. Runs from the nightly trigger (purgeExpiredRecords).
 * The audit log stores only the count, never serials or values.
 */
function purgeExpiredMsPasswords() {
  if (!isMsPasswordPurgeEnabled()) {
    return 0;
  }
  const cutoff = Date.now() - MS_PASSWORD_RETENTION_DAYS * 24 * 3600 * 1000;
  const marker = MS_PASSWORD_PURGED_PREFIX + Utilities.formatDate(new Date(), TIMEZONE, 'yyyy-MM-dd');

  const purged = withScriptLock(function () {
    const sheet = getSheetOrThrow(SHEET_DATA);
    ensureArmingColumns(sheet);
    const data = sheet.getDataRange().getValues();
    let count = 0;
    for (let i = 1; i < data.length; i++) {
      const stored = data[i][DATA_COL.MS_PASSWORD];
      if (!stored || isPurgedPasswordMarker(stored)) {
        continue;
      }
      const setAt = getMsPasswordSetAt(data[i]);
      if (setAt > 0 && setAt < cutoff) {
        sheet.getRange(i + 1, DATA_COL.MS_PASSWORD + 1).setValue(marker);
        count++;
      }
    }
    return count;
  });

  writeAuditLog('system', 'ms_password_purge', '-', 'PURGED:' + purged);
  return purged;
}


// =========================================================================
// 6. SESSIONS
// =========================================================================

function createSession(operatorId, storeId) {
  const token = Utilities.getUuid();
  CacheService.getScriptCache().put(
    'session_' + token,
    JSON.stringify({ operatorId: operatorId, storeId: storeId }),
    SESSION_TTL_SECONDS
  );
  return token;
}

/** Returns { operatorId, storeId } or null. */
function getSession(token) {
  if (typeof token !== 'string' || !UUID_PATTERN.test(token)) {
    return null;
  }
  const raw = CacheService.getScriptCache().get('session_' + token);
  if (!raw) {
    return null;
  }
  try {
    return JSON.parse(raw);
  } catch (error) {
    return null;
  }
}

function requireSession(token) {
  const session = getSession(token);
  if (!session) {
    throw new AppError(MSG.SESSION_EXPIRED);
  }
  return session;
}

function destroySession(token) {
  if (typeof token === 'string' && UUID_PATTERN.test(token)) {
    CacheService.getScriptCache().remove('session_' + token);
  }
}


// =========================================================================
// 7. REQUEST ROUTING
// =========================================================================

function parseRequestBody(e) {
  if (!e || !e.postData || !e.postData.contents) {
    throw new AppError(MSG.INVALID_REQUEST);
  }
  if (e.postData.contents.length > MAX_REQUEST_BODY_LENGTH) {
    throw new AppError('Richiesta troppo grande.');
  }
  let payload;
  try {
    payload = JSON.parse(e.postData.contents);
  } catch (error) {
    throw new AppError(MSG.INVALID_REQUEST);
  }
  if (!payload || typeof payload !== 'object' || Array.isArray(payload)) {
    throw new AppError(MSG.INVALID_REQUEST);
  }
  return payload;
}

/**
 * GET routes (no session, only API keys):
 *   - Microsoft OAuth callback and URL builder
 *   - get_uuid
 *   - get_operators, get_ocr_status          (APP_API_KEY)
 * Sensitive record access is POST-only: API keys never travel in the URL.
 */
function doGet(e) {
  try {
    const params = (e && e.parameter) || {};
    const action = params.action;

    // OAuth callback (the "state" nonce is verified inside the handler).
    if (params.state && (params.code || params.error)) {
      enforceRateLimit('oauth_callback', 60, 60);
      return handleMicrosoftCallback(params.code, params.error, params.state);
    }

    if (action === 'getAuthUrl') {
      enforceRateLimit('oauth_url', 60, 60);
      return successResponse(buildMicrosoftAuthUrl(params.session_id));
    }

    if (action === 'get_uuid') {
      enforceRateLimit('get_uuid', 120, 60);
      return successResponse({ uuid: Utilities.getUuid() });
    }

    // Web app public data routes.
    if (isValidKey(params.api_key, 'APP_API_KEY')) {
      enforceRateLimit('app_get', 300, 60);
      if (action === 'get_operators') {
        return successResponse(handleGetOperators());
      }
      if (action === 'get_ocr_status') {
        return successResponse(getOcrStatus());
      }
      throw new AppError(MSG.INVALID_REQUEST);
    }

    throw new AppError(MSG.UNAUTHORIZED);
  } catch (error) {
    return errorResponse(error);
  }
}

/**
 * POST routes:
 *   - login                              (APP_API_KEY + PIN)
 *   - get_print_jobs, confirm_print_jobs (per-store daemon key, or legacy PRINT_DAEMON_KEY)
 *   - pair_daemon                        (one-time pairing code made by a logged-in operator)
 *   - provision_serial, upload_logs      (per-store stick key, or legacy POWERSHELL_API_KEY)
 *   - pair_stick                         (one-time pairing code made by a logged-in operator)
 *   - list_logs, get_logs                (LOG_READER_KEY, developer PC only)
 *   - everything else                    (valid session token required)
 * A request without "action" is treated as insert_record (legacy clients).
 */
function doPost(e) {
  try {
    const payload = parseRequestBody(e);
    const action = payload.action || 'insert_record';

    // Public routes.
    if (action === 'login') {
      enforceRateLimit('login', 120, 60);
      return successResponse(handleLogin(payload));
    }
    if (action === 'get_print_jobs') {
      enforceRateLimit('print_daemon', 120, 60);
      return successResponse(handleGetPrintJobs(payload));
    }
    if (action === 'confirm_print_jobs') {
      enforceRateLimit('print_daemon', 120, 60);
      return successResponse(handleConfirmPrintJobs(payload));
    }
    if (action === 'pair_daemon') {
      // Codes have 6 digits and live 10 minutes: 5 tries a minute leave a guesser ~1 chance in 20,000
      enforceRateLimit('daemon_pair', 5, 60);
      return successResponse(handlePairDaemon(payload));
    }
    if (action === 'provision_serial') {
      enforceRateLimit('provisioning', 120, 60);
      const stick = requireStickAccess(payload, 'provisioning');
      return successResponse(handleProvisioningRequest(payload.serial, stick.storeId));
    }
    if (action === 'upload_logs') {
      enforceRateLimit('log_upload', 60, 60);
      const logStick = requireStickAccess(payload, 'upload_logs');
      let uploadResult = null;
      try {
        uploadResult = handleLogUpload(payload);
      } finally {
        // Sticks made before complete_job existed report the end of the job only here, with the outcome of
        // the logs. Also when the logs are refused (daily quota): the customer's data must go anyway.
        completeJobFromLogUpload(payload, logStick.storeId);
      }
      return successResponse(uploadResult);
    }
    if (action === 'complete_job') {
      enforceRateLimit('complete_job', 60, 60);
      return successResponse(handleCompleteJob(payload));
    }
    if (action === 'pair_stick') {
      // Same codes as pair_daemon (6 digits, 10 minutes, single use), same limit
      enforceRateLimit('daemon_pair', 5, 60);
      return successResponse(handlePairStick(payload));
    }
    // Reading the logs uses its own key: POWERSHELL_API_KEY ships on every USB stick.
    if (action === 'list_logs' || action === 'get_logs') {
      enforceRateLimit('log_reader', 30, 60);
      if (!isValidKey(payload.api_key, 'LOG_READER_KEY')) {
        writeAuditLog('log_reader', action, '-', 'DENIED');
        throw new AppError(MSG.UNAUTHORIZED);
      }
      return successResponse(action === 'list_logs' ? handleLogList(payload) : handleLogFetch(payload));
    }

    // Authenticated routes: the identity comes from the server-side session.
    const session = requireSession(payload.token);
    enforceRateLimit('op_' + session.operatorId, 60, 60);

    switch (action) {
      case 'check_serial_post':
        return successResponse(handleCheckSerial(payload, session));
      case 'insert_record':
        return successResponse(handleInsertRecord(payload, session));
      case 'update_record':
        return successResponse(handleUpdateRecord(payload, session));
      case 'delete_record':
        return successResponse(handleDeleteRecord(payload, session));
      case 'reprint':
        return successResponse(handleReprint(payload, session));
      case 'arm_restore':
        return successResponse(handleArmRestore(payload, session));
      case 'ocr':
        return successResponse(handleOcrRequest(payload, session));
      case 'daemon_pairing_code':
        return successResponse(handleDaemonPairingCode(session));
      case 'get_microsoft_email':
        return successResponse(handleGetMicrosoftEmail(payload));
      case 'logout':
        destroySession(payload.token);
        return successResponse({ message: 'Disconnesso.' });
      default:
        throw new AppError(MSG.INVALID_ACTION);
    }
  } catch (error) {
    return errorResponse(error);
  }
}


// =========================================================================
// 8. HANDLERS: AUTHENTICATION
// =========================================================================

function handleLogin(payload) {
  if (!isValidKey(payload.api_key, 'APP_API_KEY')) {
    throw new AppError(MSG.UNAUTHORIZED);
  }

  const operatorId = normalizeOperatorId(payload.operator_id);
  const pin = String(payload.pin === undefined || payload.pin === null ? '' : payload.pin)
    .slice(0, 64);
  if (!operatorId) {
    throw new AppError(MSG.INVALID_CREDENTIALS);
  }

  const cache = CacheService.getScriptCache();
  const failKey = 'login_fail_' + operatorId;
  const longFailKey = 'login_fail_long_' + operatorId;
  const failCount = parseInt(cache.get(failKey) || '0', 10);
  if (parseInt(cache.get(longFailKey) || '0', 10) >= LOGIN_LONG_MAX_FAILURES) {
    writeAuditLog(operatorId, 'login', '-', 'LOCKED_OUT_LONG');
    throw new AppError('Troppi tentativi falliti. Account bloccato per alcune ore: chiedi al referente di AvvioPC.');
  }
  if (failCount >= LOGIN_MAX_FAILURES) {
    writeAuditLog(operatorId, 'login', '-', 'LOCKED_OUT');
    throw new AppError('Troppi tentativi falliti. Account bloccato per 15 minuti.');
  }

  const rows = getSheetOrThrow(SHEET_OPERATORS).getDataRange().getValues();
  let operatorRow = null;
  for (let i = 1; i < rows.length; i++) {
    const isSameOperator = String(rows[i][OPERATOR_COL.ID]).trim() === operatorId;
    const isActive = String(rows[i][OPERATOR_COL.STATUS]).trim().toUpperCase() === 'ACTIVE';
    if (isSameOperator && isActive) {
      operatorRow = rows[i];
      break;
    }
  }

  // The hash is always computed so response time does not reveal whether
  // the operator exists.
  const storedHash = operatorRow ? String(operatorRow[OPERATOR_COL.PIN_HASH]).trim() : '';
  const inputHash = hashPin(pin, operatorId);
  const isValid = constantTimeEquals(inputHash, storedHash) && operatorRow !== null;

  if (!isValid) {
    cache.put(failKey, String(failCount + 1), LOGIN_LOCKOUT_SECONDS);
    const longFailures = incrementCacheCounter(longFailKey, LOGIN_LONG_WINDOW_SECONDS);
    writeAuditLog(operatorId, 'login', '-', 'FAILED');
    if (longFailures === LOGIN_LONG_MAX_FAILURES) {
      sendSecurityAlert('login_long_lock_' + operatorId, LOGIN_LONG_WINDOW_SECONDS,
        'Operatore ' + operatorId + ': ' + LOGIN_LONG_MAX_FAILURES + ' PIN sbagliati in 6 ore, account bloccato per alcune ore. Controlla AUDIT_LOG.');
    }
    const hourKey = 'login_fail_hour_' + Utilities.formatDate(new Date(), TIMEZONE, 'yyyyMMddHH');
    if (incrementCacheCounter(hourKey, 3600) >= LOGIN_ALERT_FAILURES_PER_HOUR) {
      sendSecurityAlert('login_failures_hour', 3600,
        'Più di ' + LOGIN_ALERT_FAILURES_PER_HOUR + ' PIN sbagliati nell\'ultima ora su tutti gli operatori: possibile tentativo di accesso. Controlla AUDIT_LOG.');
    }
    throw new AppError(MSG.INVALID_CREDENTIALS);
  }

  cache.remove(failKey);
  cache.remove(longFailKey);
  const storeId = String(operatorRow[OPERATOR_COL.STORE_ID]).trim();
  const token = createSession(operatorId, storeId);
  writeAuditLog(operatorId, 'login', storeId, 'SUCCESS');
  return { token: token, message: 'Accesso effettuato.' };
}

function handleGetOperators() {
  const rows = getSheetOrThrow(SHEET_OPERATORS).getDataRange().getValues();
  const operators = [];
  for (let i = 1; i < rows.length; i++) {
    const isActive = String(rows[i][OPERATOR_COL.STATUS]).trim().toUpperCase() === 'ACTIVE';
    if (isActive && rows[i][OPERATOR_COL.ID] !== '') {
      // This list is public (APP_API_KEY is in the web app source): only first name and the initial
      // of the surname, enough for colleagues to find themselves in the login menu. The PIN hash is never returned.
      const lastName = String(rows[i][OPERATOR_COL.LAST_NAME] || '').trim();
      operators.push({
        id: rows[i][OPERATOR_COL.ID],
        firstName: String(rows[i][OPERATOR_COL.FIRST_NAME] || '').trim(),
        lastName: lastName ? lastName.charAt(0).toUpperCase() + '.' : '',
        storeId: rows[i][OPERATOR_COL.STORE_ID]
      });
    }
  }
  return { data: operators };
}


// =========================================================================
// 9. HANDLERS: RECORDS
// =========================================================================

function handleCheckSerial(payload, session) {
  const serial = normalizeSerial(payload.serial);
  const data = getSheetOrThrow(SHEET_DATA).getDataRange().getValues();
  const rowIndex = findRecordRow(data, serial);

  if (rowIndex === -1) {
    return { exists: false };
  }

  const row = data[rowIndex];
  const isOwnStore = String(row[DATA_COL.STORE_ID]).trim() === session.storeId;

  // Records from other stores are returned WITHOUT any credential.
  if (!isOwnStore) {
    return {
      exists: true,
      restricted: true,
      record: {
        timestamp: row[DATA_COL.TIMESTAMP],
        operator_id: row[DATA_COL.OPERATOR_ID],
        store_id: row[DATA_COL.STORE_ID],
        pc_serial: row[DATA_COL.PC_SERIAL],
        local_account: '',
        office_suite: row[DATA_COL.OFFICE_SUITE],
        office_key: '',
        antivirus: row[DATA_COL.ANTIVIRUS],
        antivirus_key: '',
        cyber: row[DATA_COL.CYBER],
        microsoft_account: '',
        microsoft_password: '',
        windows_update: row[DATA_COL.WINDOWS_UPDATE]
      }
    };
  }

  const keys = loadCryptoKeys();
  const msPassword = readMsPassword(row, keys);
  return {
    exists: true,
    record: {
      timestamp: row[DATA_COL.TIMESTAMP],
      operator_id: row[DATA_COL.OPERATOR_ID],
      store_id: row[DATA_COL.STORE_ID],
      pc_serial: row[DATA_COL.PC_SERIAL],
      local_account: decryptField(row[DATA_COL.LOCAL_ACCOUNT], keys),
      office_suite: row[DATA_COL.OFFICE_SUITE],
      office_key: decryptField(row[DATA_COL.OFFICE_KEY], keys),
      antivirus: row[DATA_COL.ANTIVIRUS],
      antivirus_key: decryptField(row[DATA_COL.ANTIVIRUS_KEY], keys),
      cyber: row[DATA_COL.CYBER],
      microsoft_account: decryptField(row[DATA_COL.MS_ACCOUNT], keys),
      microsoft_password: msPassword.value,
      microsoft_password_status: msPassword.status,
      microsoft_password_purged_on: msPassword.purgedOn,
      windows_update: row[DATA_COL.WINDOWS_UPDATE],
      armed_until: getArmedUntilIso(row)
    }
  };
}

function validateRecordPayload(payload) {
  return {
    pcSerial: normalizeSerial(payload.pc_serial),
    localAccount: normalizeSecretText(payload.local_account, 'Account locale', 256),
    officeSuite: normalizeText(payload.office_suite, 'Suite Office', 100),
    officeKey: normalizeSecretText(payload.office_key, 'Chiave Office', 256).trim(),
    antivirus: normalizeText(payload.antivirus, 'Antivirus', 100),
    antivirusKey: normalizeSecretText(payload.antivirus_key, 'Chiave antivirus', 256).trim(),
    cyber: normalizeText(payload.cyber, 'Cyber', 100),
    msAccount: normalizeSecretText(payload.microsoft_account, 'Account Microsoft', 256).trim(),
    msPassword: normalizeSecretText(payload.microsoft_password, 'Password Microsoft', 256),
    windowsUpdate: normalizeText(payload.windows_update, 'Windows Update', 100)
  };
}

function handleInsertRecord(payload, session) {
  const record = validateRecordPayload(payload);

  return withScriptLock(function () {
    const sheet = getSheetOrThrow(SHEET_DATA);
    ensureArmingColumns(sheet);
    const data = sheet.getDataRange().getValues();

    if (findRecordRow(data, record.pcSerial) !== -1) {
      throw new AppError('Il seriale esiste già. Impossibile procedere.');
    }

    // Operator and store come from the session, never from the request.
    sheet.appendRow([
      new Date().toISOString(),
      session.operatorId,
      session.storeId,
      record.pcSerial,
      encryptField(record.localAccount),
      record.officeSuite,
      encryptField(record.officeKey),
      record.antivirus,
      encryptField(record.antivirusKey),
      record.cyber,
      encryptField(record.msAccount),
      encryptField(record.msPassword),
      record.windowsUpdate,
      PRINT_STATUS.PENDING,
      Date.now() + ARM_HOURS_ON_REGISTRATION * 3600 * 1000,
      ARM_MAX_DELIVERIES,
      record.msPassword ? Date.now() : '',
      ''
    ]);

    writeAuditLog(session.operatorId, 'insert_record', record.pcSerial, 'SUCCESS');
    return { message: 'Dati salvati.' };
  });
}

// Corrects an existing record of the operator's own store (e.g. a mistyped password): every
// editable field is replaced and encrypted again, the report goes back to the print queue.
// Timestamp, operator, store, serial and the arming state (ARMED_UNTIL, ARM_ATTEMPTS_LEFT) are
// kept: a correction must not re-enable the serial. AUDIT_LOG records which fields changed,
// never their values.
function handleUpdateRecord(payload, session) {
  const record = validateRecordPayload(payload);

  return withScriptLock(function () {
    const sheet = getSheetOrThrow(SHEET_DATA);
    const data = sheet.getDataRange().getValues();
    const rowIndex = findRecordRow(data, record.pcSerial);

    if (rowIndex === -1) {
      throw new AppError('Record non trovato.');
    }
    if (String(data[rowIndex][DATA_COL.STORE_ID]).trim() !== session.storeId) {
      writeAuditLog(session.operatorId, 'update_record', record.pcSerial, 'DENIED');
      throw new AppError('Non hai i permessi per modificare record di altri negozi.');
    }

    ensureArmingColumns(sheet);
    const row = data[rowIndex];
    const keys = loadCryptoKeys();
    const currentPassword = readMsPassword(row, keys);
    // A purged password left empty in the form stays purged (marker kept, nothing changed).
    const keepPurgedMarker = currentPassword.status === MS_PASSWORD_STATUS.PURGED && record.msPassword === '';
    const fields = [
      { col: DATA_COL.LOCAL_ACCOUNT, label: 'account locale', value: record.localAccount, secret: true },
      { col: DATA_COL.OFFICE_SUITE, label: 'office', value: record.officeSuite, secret: false },
      { col: DATA_COL.OFFICE_KEY, label: 'chiave office', value: record.officeKey, secret: true },
      { col: DATA_COL.ANTIVIRUS, label: 'antivirus', value: record.antivirus, secret: false },
      { col: DATA_COL.ANTIVIRUS_KEY, label: 'chiave antivirus', value: record.antivirusKey, secret: true },
      { col: DATA_COL.CYBER, label: 'cyber', value: record.cyber, secret: false },
      { col: DATA_COL.MS_ACCOUNT, label: 'account microsoft', value: record.msAccount, secret: true },
      { col: DATA_COL.MS_PASSWORD, label: 'password microsoft', value: record.msPassword, secret: true, msPassword: true },
      { col: DATA_COL.WINDOWS_UPDATE, label: 'windows update', value: record.windowsUpdate, secret: false }
    ];

    const changed = [];
    const newValues = fields.map(function (f) {
      if (f.msPassword) {
        if (keepPurgedMarker) return row[f.col];
        if (currentPassword.status === MS_PASSWORD_STATUS.PURGED || currentPassword.value !== f.value) {
          changed.push(f.label);
        }
        return encryptField(f.value);
      }
      const current = f.secret ? decryptField(row[f.col], keys) : String(row[f.col]);
      if (String(current) !== String(f.value)) changed.push(f.label);
      return f.secret ? encryptField(f.value) : f.value;
    });

    if (changed.length === 0) {
      return { message: 'Nessuna modifica: i dati sono uguali a quelli registrati.' };
    }

    // Columns LOCAL_ACCOUNT..WINDOWS_UPDATE are contiguous (4..12)
    sheet.getRange(rowIndex + 1, DATA_COL.LOCAL_ACCOUNT + 1, 1, newValues.length).setValues([newValues]);
    sheet.getRange(rowIndex + 1, DATA_COL.PRINT_STATUS + 1).setValue(PRINT_STATUS.PENDING);
    if (changed.indexOf('password microsoft') !== -1) {
      // The 30-day retention restarts from the new password.
      sheet.getRange(rowIndex + 1, DATA_COL.MS_PASSWORD_SET_AT + 1).setValue(record.msPassword ? Date.now() : '');
    }
    writeAuditLog(session.operatorId, 'update_record', record.pcSerial, 'SUCCESS: ' + changed.join(', '));
    return { message: 'Dati aggiornati (' + changed.join(', ') + '). Il report corretto è in stampa.' };
  });
}

function handleDeleteRecord(payload, session) {
  const serial = normalizeSerial(payload.pc_serial);

  return withScriptLock(function () {
    const sheet = getSheetOrThrow(SHEET_DATA);
    const data = sheet.getDataRange().getValues();
    const rowIndex = findRecordRow(data, serial);

    if (rowIndex === -1) {
      throw new AppError('Record non trovato.');
    }
    if (String(data[rowIndex][DATA_COL.STORE_ID]).trim() !== session.storeId) {
      writeAuditLog(session.operatorId, 'delete_record', serial, 'DENIED');
      throw new AppError('Non hai i permessi per eliminare record di altri negozi.');
    }

    sheet.deleteRow(rowIndex + 1);
    writeAuditLog(session.operatorId, 'delete_record', serial, 'SUCCESS');
    return { message: 'Record eliminato.' };
  });
}

function handleReprint(payload, session) {
  const serial = normalizeSerial(payload.pc_serial);

  return withScriptLock(function () {
    const sheet = getSheetOrThrow(SHEET_DATA);
    const data = sheet.getDataRange().getValues();
    const rowIndex = findRecordRow(data, serial);

    if (rowIndex === -1) {
      throw new AppError('Seriale non trovato.');
    }
    if (String(data[rowIndex][DATA_COL.STORE_ID]).trim() !== session.storeId) {
      writeAuditLog(session.operatorId, 'reprint', serial, 'DENIED');
      throw new AppError('Non hai i permessi per ristampare record di altri negozi.');
    }

    sheet.getRange(rowIndex + 1, DATA_COL.PRINT_STATUS + 1).setValue(PRINT_STATUS.PENDING);
    writeAuditLog(session.operatorId, 'reprint', serial, 'SUCCESS');
    return { message: 'Ristampa messa in coda.' };
  });
}


// -------------------------------------------------------------------------
// Serial arming helpers
// -------------------------------------------------------------------------

/** Adds the arming columns (and their headers) to sheets created before this feature. */
function ensureArmingColumns(sheet) {
  if (sheet.getMaxColumns() < DATA_COLUMN_COUNT) {
    sheet.insertColumnsAfter(sheet.getMaxColumns(), DATA_COLUMN_COUNT - sheet.getMaxColumns());
  }
  const headerCell = sheet.getRange(1, DATA_COL.ARMED_UNTIL + 1, 1, 4);
  const headers = headerCell.getValues()[0];
  if (String(headers[0]).trim() !== DATA_HEADER_ARMED_UNTIL ||
      String(headers[2]).trim() !== DATA_HEADER_MS_PASSWORD_SET_AT ||
      String(headers[3]).trim() !== DATA_HEADER_JOB_DONE_AT) {
    headerCell.setValues([[DATA_HEADER_ARMED_UNTIL, DATA_HEADER_ARM_ATTEMPTS, DATA_HEADER_MS_PASSWORD_SET_AT,
      DATA_HEADER_JOB_DONE_AT]]);
  }
}

/** True when the row may be delivered to PowerShell right now. */
function isRowArmed(row) {
  const armedUntil = Number(row[DATA_COL.ARMED_UNTIL]);
  const attemptsLeft = Number(row[DATA_COL.ARM_ATTEMPTS_LEFT]);
  return armedUntil > Date.now() && attemptsLeft > 0;
}

/** ISO expiry for the web app, or '' when the serial is not armed. */
function getArmedUntilIso(row) {
  return isRowArmed(row) ? new Date(Number(row[DATA_COL.ARMED_UNTIL])).toISOString() : '';
}

function handleArmRestore(payload, session) {
  const serial = normalizeSerial(payload.pc_serial);

  return withScriptLock(function () {
    const sheet = getSheetOrThrow(SHEET_DATA);
    ensureArmingColumns(sheet);
    const data = sheet.getDataRange().getValues();
    const rowIndex = findRecordRow(data, serial);

    if (rowIndex === -1) {
      throw new AppError('Seriale non trovato.');
    }
    if (String(data[rowIndex][DATA_COL.STORE_ID]).trim() !== session.storeId) {
      writeAuditLog(session.operatorId, 'arm_restore', serial, 'DENIED');
      throw new AppError('Non hai i permessi per preparare il ripristino di PC di altri negozi.');
    }

    const armedUntil = Date.now() + ARM_HOURS_ON_RESTORE * 3600 * 1000;
    sheet.getRange(rowIndex + 1, DATA_COL.ARMED_UNTIL + 1, 1, 2)
      .setValues([[armedUntil, ARM_MAX_DELIVERIES]]);
    // The PC is being installed again: the job is open, its end will be reported again
    sheet.getRange(rowIndex + 1, DATA_COL.JOB_DONE_AT + 1).setValue('');
    writeAuditLog(session.operatorId, 'arm_restore', serial, 'SUCCESS');
    const passwordPurged = isPurgedPasswordMarker(data[rowIndex][DATA_COL.MS_PASSWORD]);
    return {
      message: 'Ripristino preparato: il PC può ricevere i dati per le prossime ' +
        ARM_HOURS_ON_RESTORE + ' ore.' +
        (passwordPurged
          ? '\n\nAttenzione: la password Microsoft del cliente non è più salvata (si cancella dopo ' +
            MS_PASSWORD_RETENTION_DAYS + ' giorni). Sul PC comparirà un avviso: servirà la password del cliente, ' +
            'altrimenti si prosegue solo con l\'account locale.'
          : ''),
      armed_until: new Date(armedUntil).toISOString(),
      microsoft_password_status: passwordPurged ? MS_PASSWORD_STATUS.PURGED : ''
    };
  });
}


// =========================================================================
// 10. HANDLERS: POWERSHELL PROVISIONING
// =========================================================================
// Exact serial match only: partial matches could hand the credentials of
// one PC to a different machine.

// stickStoreId: store of the per-store stick key, or null for the legacy shared key.
function handleProvisioningRequest(rawSerial, stickStoreId) {
  const serial = normalizeSerial(rawSerial);

  // The lock makes "check armed + consume one delivery" atomic.
  return withScriptLock(function () {
    const sheet = getSheetOrThrow(SHEET_DATA);
    const data = sheet.getDataRange().getValues();
    const rowIndex = findRecordRow(data, serial);

    if (rowIndex === -1) {
      writeAuditLog('powershell', 'provisioning', serial, 'NOT_FOUND');
      // Keeps the legacy response shape: { status: "not_found" }.
      return { status: 'not_found' };
    }

    const row = data[rowIndex];
    // A store's stick only receives the PCs registered by that store. Checked before the arming state and
    // answered like an unknown serial: a stick of another store learns nothing and consumes no delivery.
    if (stickStoreId && String(row[DATA_COL.STORE_ID]).trim() !== stickStoreId) {
      writeAuditLog('powershell', 'provisioning', serial, 'STORE_MISMATCH (stick ' + stickStoreId + ')');
      sendSecurityAlert('stick_store_mismatch_' + stickStoreId, 3600,
        'La chiavetta del negozio ' + stickStoreId + ' ha chiesto i dati di un PC registrato da un altro negozio. ' +
        'Se nessuno ha portato un PC da un negozio all\'altro, controlla AUDIT_LOG.');
      return { status: 'not_found' };
    }
    if (TEST_VM_SERIALS.indexOf(serial) !== -1) {
      writeAuditLog('powershell', 'provisioning', serial, 'SUCCESS (test VM, arming bypassed)');
      return buildProvisioningResponse(row);
    }

    if (!isRowArmed(row)) {
      // Same answer as an unknown serial, so the response does not reveal that it exists.
      writeAuditLog('powershell', 'provisioning', serial, 'NOT_ARMED');
      return { status: 'not_found' };
    }

    const attemptsLeft = Number(row[DATA_COL.ARM_ATTEMPTS_LEFT]) - 1;
    const cells = sheet.getRange(rowIndex + 1, DATA_COL.ARMED_UNTIL + 1, 1, 2);
    cells.setValues([[attemptsLeft > 0 ? row[DATA_COL.ARMED_UNTIL] : 0, attemptsLeft]]);

    writeAuditLog('powershell', 'provisioning', serial, 'SUCCESS (left: ' + attemptsLeft + ')');
    return buildProvisioningResponse(row);
  });
}

function buildProvisioningResponse(row) {
  const keys = loadCryptoKeys();
  const msPassword = readMsPassword(row, keys);
  return {
    match_type: 'exact_match',
    db_serial: String(row[DATA_COL.PC_SERIAL]).trim(),
    operator: row[DATA_COL.OPERATOR_ID],
    store_id: row[DATA_COL.STORE_ID],
    pc_serial: row[DATA_COL.PC_SERIAL],
    local_account: decryptField(row[DATA_COL.LOCAL_ACCOUNT], keys),
    office_suite: row[DATA_COL.OFFICE_SUITE],
    office_key: decryptField(row[DATA_COL.OFFICE_KEY], keys),
    antivirus: row[DATA_COL.ANTIVIRUS],
    antivirus_key: decryptField(row[DATA_COL.ANTIVIRUS_KEY], keys),
    cyber: row[DATA_COL.CYBER],
    msa_email: decryptField(row[DATA_COL.MS_ACCOUNT], keys),
    msa_password: msPassword.value,
    // "purged": the password was deleted after MS_PASSWORD_RETENTION_DAYS. The USB stick must
    // stop with a blocking screen: type the customer's password, or continue with a local account only.
    msa_password_status: msPassword.status,
    msa_password_purged_on: msPassword.purgedOn,
    windows_update: row[DATA_COL.WINDOWS_UPDATE]
  };
}

// ---- End of the installation: the customer's data is deleted -------------
// complete_job, sent by phase 3 just before the final reboot, while the PC still has network and key:
//   outcome OK / ISSUES : the job is over, the row is deleted (or marked, if the report is not printed yet)
//   outcome HOLD        : manual work left on the PC. Nothing is deleted; the answer carries a token that
//                         lets the deferred cleanup report the end at a later logon, when the PC no longer
//                         holds any key. The token is good for that single row and only for its deletion.
//   token               : sent by the deferred cleanup, same effect as OK

function jobCompletionToken(row) {
  return computeHmacHex('job:' + String(row[DATA_COL.PC_SERIAL]).trim().toUpperCase() + ':' +
    String(row[DATA_COL.TIMESTAMP]), getStickMasterKey());
}

function handleCompleteJob(payload) {
  if (payload.token) {
    return completeJob(payload.serial, JOB_OUTCOMES_DONE[0], null, String(payload.token));
  }
  const stick = requireStickAccess(payload, 'complete_job');
  return completeJob(payload.serial, payload.outcome, stick.storeId, null);
}

/** Never throws: the log upload has its own answer and must not fail because of this. */
function completeJobFromLogUpload(payload, stickStoreId) {
  try {
    const outcome = String(payload.outcome || '').toUpperCase();
    if (JOB_OUTCOMES_DONE.indexOf(outcome) !== -1) {
      completeJob(payload.serial, outcome, stickStoreId, null);
    }
  } catch (error) {
    console.error('Job completion from the log upload failed: ' + error);
  }
}

// stickStoreId: store of the stick key, null for the legacy shared key or for a token.
function completeJob(rawSerial, rawOutcome, stickStoreId, token) {
  const serial = normalizeSerial(rawSerial);
  const outcome = String(rawOutcome || '').toUpperCase();
  const isDone = JOB_OUTCOMES_DONE.indexOf(outcome) !== -1;
  if (!isDone && outcome !== JOB_OUTCOME_HOLD) {
    throw new AppError(MSG.INVALID_REQUEST);
  }
  if (TEST_VM_SERIALS.indexOf(serial) !== -1) {
    return { job: JOB_STATE.TEST_VM };   // its row is reused by every test run
  }

  return withScriptLock(function () {
    const sheet = getSheetOrThrow(SHEET_DATA);
    const data = sheet.getDataRange().getValues();
    const rowIndex = findRecordRow(data, serial);
    const row = rowIndex === -1 ? null : data[rowIndex];

    // Refused like an unknown serial: row of another store, wrong token, or data never delivered to a PC
    // since the serial was last armed (a key alone must not be enough to delete a waiting job).
    const isAllowed = row !== null &&
      (!stickStoreId || String(row[DATA_COL.STORE_ID]).trim() === stickStoreId) &&
      (token !== null
        ? constantTimeEquals(token, jobCompletionToken(row))
        : Number(row[DATA_COL.ARM_ATTEMPTS_LEFT]) < ARM_MAX_DELIVERIES);
    if (!isAllowed) {
      if (row !== null) {
        writeAuditLog('powershell', 'complete_job', serial, 'DENIED');
      }
      return { job: JOB_STATE.NOT_FOUND };
    }

    if (!isDone) {
      writeAuditLog('powershell', 'complete_job', serial, 'HOLD');
      return { job: JOB_STATE.HOLD, completion_token: jobCompletionToken(row) };
    }
    if (String(row[DATA_COL.PRINT_STATUS]).trim() === PRINT_STATUS.DONE) {
      sheet.deleteRow(rowIndex + 1);
      writeAuditLog('powershell', 'complete_job', serial, 'DELETED');
      return { job: JOB_STATE.DELETED };
    }
    // The paper report is the only copy left to the customer: the row waits for confirm_print_jobs
    ensureArmingColumns(sheet);
    sheet.getRange(rowIndex + 1, DATA_COL.JOB_DONE_AT + 1).setValue(Date.now());
    writeAuditLog('powershell', 'complete_job', serial, 'WAITING_PRINT');
    return { job: JOB_STATE.WAITING_PRINT };
  });
}


// =========================================================================
// 11. HANDLERS: PRINT QUEUE
// =========================================================================

function printClaimKey(serial) {
  return 'print_claim_' + String(serial).trim().toUpperCase();
}

function isJobPrintable(status, serial, cache) {
  if (status === PRINT_STATUS.PENDING) {
    return true;
  }
  return PRINT_REQUIRES_CONFIRMATION &&
    status === PRINT_STATUS.IN_PROGRESS &&
    !cache.get(printClaimKey(serial));
}

// ---- Per-store daemon keys ----------------------------------------------
// Each store has its own key: HMAC-SHA256(PRINT_DAEMON_MASTER_KEY, "store:" + storeId). A key only
// opens the print queue of its own store, so a config.json copied from one print PC no longer reads
// the reports of every store. The old key shared by all stores (PRINT_DAEMON_KEY) keeps working until
// the Script Property PRINT_DAEMON_LEGACY_KEY_ALLOWED is set to "false": move the stores one at a time
// (menu "Genera chiave demone per negozio"), check AUDIT_LOG for LEGACY_KEY rows, then turn it off.

// Property name in a constant: the deploy workflow refuses setProperty('<secret name>', ...) written
// literally, so a hard-coded secret value can never be deployed.
const DAEMON_MASTER_KEY_PROPERTY = 'PRINT_DAEMON_MASTER_KEY';

function getDaemonMasterKey() {
  const props = PropertiesService.getScriptProperties();
  let master = props.getProperty(DAEMON_MASTER_KEY_PROPERTY);
  if (!master) {
    master = withScriptLock(function () {
      const existing = props.getProperty(DAEMON_MASTER_KEY_PROPERTY);
      if (existing) return existing;
      const created = generateRandomSecret();
      props.setProperty(DAEMON_MASTER_KEY_PROPERTY, created);
      return created;
    });
  }
  return master;
}

function deriveStoreDaemonKey(storeId) {
  return computeHmacHex('store:' + storeId, getDaemonMasterKey());
}

function isLegacyDaemonKeyAllowed() {
  return getSecret('PRINT_DAEMON_LEGACY_KEY_ALLOWED') !== 'false';
}

/** Checks the daemon key for one store. Returns 'store', 'legacy' or '' (denied). */
function checkDaemonKey(candidate, storeId) {
  if (typeof candidate !== 'string' || candidate === '') {
    return '';
  }
  if (constantTimeEquals(candidate, deriveStoreDaemonKey(storeId))) {
    return 'store';
  }
  if (isLegacyDaemonKeyAllowed() && isValidKey(candidate, 'PRINT_DAEMON_KEY')) {
    // One row per store per day: shows which stores still have to be moved to their own key
    writeAuditLogThrottled('legacy_daemon_key_' + storeId, 86400, 'print_daemon', 'legacy_key', storeId, 'LEGACY_KEY');
    return 'legacy';
  }
  return '';
}

/** Validates store and key of a daemon request; throws UNAUTHORIZED on a wrong pair. */
function requireDaemonAccess(payload, action) {
  let storeId;
  try {
    storeId = normalizeStoreId(payload.store_id);
  } catch (error) {
    writeAuditLogThrottled(action + '_denied', 600, 'print_daemon', action, '-', 'DENIED');
    throw new AppError(MSG.UNAUTHORIZED);
  }
  if (!checkDaemonKey(payload.daemon_key, storeId)) {
    // A daemon with a wrong key retries forever: one row every 10 minutes is enough to notice it
    writeAuditLogThrottled(action + '_denied_' + storeId, 600, 'print_daemon', action, storeId, 'DENIED');
    throw new AppError(MSG.UNAUTHORIZED);
  }
  return storeId;
}

// ---- Per-store USB stick keys -------------------------------------------
// Same scheme as the daemon: each store's stick has its own key, HMAC-SHA256(STICK_MASTER_KEY,
// "stick:" + storeId), obtained once with a pairing code when the stick is made (AvvioPC Pro USB Maker)
// and written on the stick, never inside the public package. With it a stick only receives the PCs of its
// own store. The old key shared by every stick (POWERSHELL_API_KEY, inside the package) keeps working until
// the Script Property POWERSHELL_LEGACY_KEY_ALLOWED is set to "false": check AUDIT_LOG for LEGACY_KEY rows
// of action "provisioning" first. Deleting STICK_MASTER_KEY revokes every stick at once.

const STICK_MASTER_KEY_PROPERTY = 'STICK_MASTER_KEY';

function getStickMasterKey() {
  const props = PropertiesService.getScriptProperties();
  let master = props.getProperty(STICK_MASTER_KEY_PROPERTY);
  if (!master) {
    master = withScriptLock(function () {
      const existing = props.getProperty(STICK_MASTER_KEY_PROPERTY);
      if (existing) return existing;
      const created = generateRandomSecret();
      props.setProperty(STICK_MASTER_KEY_PROPERTY, created);
      return created;
    });
  }
  return master;
}

function deriveStoreStickKey(storeId) {
  return computeHmacHex('stick:' + storeId, getStickMasterKey());
}

function isLegacyStickKeyAllowed() {
  return getSecret('POWERSHELL_LEGACY_KEY_ALLOWED') !== 'false';
}

/**
 * Checks the key of a USB stick request. Returns { storeId } for a per-store key, { storeId: null } for
 * the legacy shared key; throws UNAUTHORIZED otherwise.
 */
function requireStickAccess(payload, action) {
  if (payload.stick_key !== undefined && payload.stick_key !== null && payload.stick_key !== '') {
    let storeId = '';
    try {
      storeId = normalizeStoreId(payload.store_id);
    } catch (error) {
      storeId = '';
    }
    if (storeId && typeof payload.stick_key === 'string' &&
        constantTimeEquals(payload.stick_key, deriveStoreStickKey(storeId))) {
      return { storeId: storeId };
    }
    writeAuditLogThrottled(action + '_stick_denied_' + (storeId || '-'), 600, 'powershell', action, storeId || '-', 'DENIED');
    throw new AppError(MSG.UNAUTHORIZED);
  }
  if (isLegacyStickKeyAllowed() && isValidKey(payload.api_key, 'POWERSHELL_API_KEY')) {
    // One row per action per day: shows that sticks without a store key are still around
    writeAuditLogThrottled('legacy_stick_key_' + action, 86400, 'powershell', action, '-', 'LEGACY_KEY');
    return { storeId: null };
  }
  writeAuditLog('powershell', action, '-', 'DENIED');
  throw new AppError(MSG.UNAUTHORIZED);
}

// ---- Pairing a print daemon with a one-time code ------------------------
// A logged-in operator asks the web app for a code (6 digits, valid 10 minutes, usable once) and types
// it into the daemon settings on the store PC. The daemon swaps it for its store ID and store key, so
// the key itself never travels by chat, email or voice. The store is the one of the operator's session.

const DAEMON_PAIRING_TTL_SECONDS = 600;
const DAEMON_PAIRING_CODE_PATTERN = /^\d{6}$/;

function daemonPairingCacheKey(code) {
  return 'daemon_pair_' + code;
}

function newDaemonPairingCode() {
  // getUuid is a random (v4) UUID: 8 hex digits give 32 random bits, more than enough for 6 digits
  const value = parseInt(Utilities.getUuid().replace(/-/g, '').slice(0, 8), 16) % 1000000;
  return ('000000' + value).slice(-6);
}

function handleDaemonPairingCode(session) {
  const storeId = normalizeStoreId(session.storeId);
  enforceRateLimit('daemon_pair_code_' + session.operatorId, 5, 600);
  const cache = CacheService.getScriptCache();

  // Only the newest code of an operator works
  const operatorKey = 'daemon_pair_op_' + session.operatorId;
  const previous = cache.get(operatorKey);
  if (previous) {
    cache.remove(daemonPairingCacheKey(previous));
  }

  let code = '';
  for (let attempt = 0; attempt < 5 && !code; attempt++) {
    const candidate = newDaemonPairingCode();
    if (!cache.get(daemonPairingCacheKey(candidate))) {
      code = candidate;
    }
  }
  if (!code) {
    throw new AppError(MSG.SERVER_BUSY);
  }

  cache.put(
    daemonPairingCacheKey(code),
    JSON.stringify({ storeId: storeId, operatorId: session.operatorId }),
    DAEMON_PAIRING_TTL_SECONDS
  );
  cache.put(operatorKey, code, DAEMON_PAIRING_TTL_SECONDS);
  writeAuditLog(session.operatorId, 'daemon_pairing_code', storeId, 'CREATED');
  return { code: code, store_id: storeId, expires_in_minutes: DAEMON_PAIRING_TTL_SECONDS / 60 };
}

function handlePairDaemon(payload) {
  const entry = consumePairingCode(payload, 'print_daemon', 'pair_daemon');
  return { store_id: entry.storeId, daemon_key: deriveStoreDaemonKey(entry.storeId) };
}

// The same one-time codes pair the store's USB stick (AvvioPC Pro USB Maker asks for one).
function handlePairStick(payload) {
  const entry = consumePairingCode(payload, 'usb_maker', 'pair_stick');
  return { store_id: entry.storeId, stick_key: deriveStoreStickKey(entry.storeId) };
}

/** Validates and uses up a pairing code. Returns { storeId, operatorId } of the operator who made it. */
function consumePairingCode(payload, actor, action) {
  const code = String(payload.code === undefined || payload.code === null ? '' : payload.code)
    .replace(/\s/g, '');
  if (!DAEMON_PAIRING_CODE_PATTERN.test(code)) {
    throw new AppError('Codice di abbinamento non valido.');
  }

  return withScriptLock(function () {
    const cache = CacheService.getScriptCache();
    const raw = cache.get(daemonPairingCacheKey(code));
    if (!raw) {
      writeAuditLogThrottled(action + '_failed', 600, actor, action, '-', 'FAILED');
      throw new AppError('Codice di abbinamento non valido o scaduto. Generane uno nuovo dalla web app.');
    }
    // Used once: removed before anything else can read it
    cache.remove(daemonPairingCacheKey(code));

    let entry;
    try {
      entry = JSON.parse(raw);
    } catch (error) {
      throw new AppError('Codice di abbinamento non valido o scaduto. Generane uno nuovo dalla web app.');
    }
    const storeId = normalizeStoreId(entry.storeId);
    if (cache.get('daemon_pair_op_' + entry.operatorId) === code) {
      cache.remove('daemon_pair_op_' + entry.operatorId);
    }
    writeAuditLog(entry.operatorId, action, storeId, 'PAIRED');
    return { storeId: storeId, operatorId: entry.operatorId };
  });
}

function handleGetPrintJobs(payload) {
  const storeId = requireDaemonAccess(payload, 'get_print_jobs');

  return withScriptLock(function () {
    const spreadsheet = SpreadsheetApp.getActiveSpreadsheet();
    const sheet = getSheetOrThrow(SHEET_DATA);
    const template = loadPrintTemplate();
    const catalog = loadSoftwareCatalog(spreadsheet);
    const keys = loadCryptoKeys();
    const cache = CacheService.getScriptCache();
    const data = sheet.getDataRange().getValues();
    const jobs = [];

    for (let i = 1; i < data.length; i++) {
      const row = data[i];
      if (String(row[DATA_COL.STORE_ID]).trim() !== storeId) {
        continue;
      }
      const serial = String(row[DATA_COL.PC_SERIAL]).trim();
      const status = String(row[DATA_COL.PRINT_STATUS]).trim();
      if (!isJobPrintable(status, serial, cache)) {
        continue;
      }

      const job = {
        timestamp: row[DATA_COL.TIMESTAMP],
        operator_id: row[DATA_COL.OPERATOR_ID],
        store_id: row[DATA_COL.STORE_ID],
        pc_serial: row[DATA_COL.PC_SERIAL],
        local_account: decryptField(row[DATA_COL.LOCAL_ACCOUNT], keys),
        office_suite: row[DATA_COL.OFFICE_SUITE],
        office_key: decryptField(row[DATA_COL.OFFICE_KEY], keys),
        antivirus: row[DATA_COL.ANTIVIRUS],
        antivirus_key: decryptField(row[DATA_COL.ANTIVIRUS_KEY], keys),
        cyber: row[DATA_COL.CYBER],
        microsoft_account: decryptField(row[DATA_COL.MS_ACCOUNT], keys),
        microsoft_password: readMsPassword(row, keys).value,
        microsoft_password_purged: isPurgedPasswordMarker(row[DATA_COL.MS_PASSWORD]),
        windows_update: row[DATA_COL.WINDOWS_UPDATE]
      };
      job.compiled_html = renderPrintTemplate(template, buildPrintValues(job, catalog));
      jobs.push(job);

      const statusCell = sheet.getRange(i + 1, DATA_COL.PRINT_STATUS + 1);
      if (PRINT_REQUIRES_CONFIRMATION) {
        statusCell.setValue(PRINT_STATUS.IN_PROGRESS);
        cache.put(printClaimKey(serial), '1', PRINT_CLAIM_SECONDS);
      } else {
        statusCell.setValue(PRINT_STATUS.DONE);
      }
    }

    // The daemon polls continuously: only polls that actually delivered something are worth a row
    if (jobs.length > 0) {
      writeAuditLog('print_daemon', 'get_print_jobs', storeId, 'DELIVERED:' + jobs.length);
    }
    return { data: jobs };
  });
}

/** Used only when PRINT_REQUIRES_CONFIRMATION is true. Deletes the rows whose installation is already over. */
function handleConfirmPrintJobs(payload) {
  const storeId = requireDaemonAccess(payload, 'confirm_print_jobs');
  const serials = Array.isArray(payload.serials) ? payload.serials.slice(0, 200) : [];
  const serialSet = {};
  serials.forEach(function (serial) {
    serialSet[String(serial).trim().toUpperCase()] = true;
  });

  return withScriptLock(function () {
    const sheet = getSheetOrThrow(SHEET_DATA);
    const cache = CacheService.getScriptCache();
    const data = sheet.getDataRange().getValues();
    let confirmed = 0;
    let deleted = 0;

    // Bottom-up: deleting a row must not shift the rows still to check
    for (let i = data.length - 1; i > 0; i--) {
      const serial = String(data[i][DATA_COL.PC_SERIAL]).trim().toUpperCase();
      const isSameStore = String(data[i][DATA_COL.STORE_ID]).trim() === storeId;
      const isInProgress = String(data[i][DATA_COL.PRINT_STATUS]).trim() === PRINT_STATUS.IN_PROGRESS;
      if (isSameStore && isInProgress && serialSet[serial]) {
        if (Number(data[i][DATA_COL.JOB_DONE_AT]) > 0) {
          sheet.deleteRow(i + 1);   // installation already over, only the print was missing
          deleted++;
        } else {
          sheet.getRange(i + 1, DATA_COL.PRINT_STATUS + 1).setValue(PRINT_STATUS.DONE);
        }
        cache.remove(printClaimKey(serial));
        confirmed++;
      }
    }

    writeAuditLog('print_daemon', 'confirm_print_jobs', storeId, 'CONFIRMED:' + confirmed + (deleted ? ' DELETED:' + deleted : ''));
    return { message: 'Conferma registrata.', confirmed: confirmed };
  });
}

// ---- Print template rendering -------------------------------------------

function loadPrintTemplate() {
  try {
    return HtmlService.createHtmlOutputFromFile(PRINT_TEMPLATE_FILE).getContent();
  } catch (error) {
    throw new Error('Print template "' + PRINT_TEMPLATE_FILE + '" is missing or unreadable.');
  }
}

/** Returns { "01A": { name, desc }, ... } from the CONFIG_SOFTWARE sheet. */
function loadSoftwareCatalog(spreadsheet) {
  const catalog = {};
  const configSheet = spreadsheet.getSheetByName(SHEET_SOFTWARE_CONFIG);
  if (!configSheet) {
    return catalog;
  }
  const rows = configSheet.getDataRange().getValues();
  for (let i = 1; i < rows.length; i++) {
    const slotKey = String(rows[i][0]).trim().toUpperCase();
    if (slotKey !== '') {
      catalog[slotKey] = {
        name: String(rows[i][1]).trim(),
        desc: String(rows[i][2]).trim()
      };
    }
  }
  return catalog;
}

function formatTimestamp(value) {
  if (!value) {
    return 'N/D';
  }
  try {
    const date = value instanceof Date ? value : new Date(value);
    return Utilities.formatDate(date, TIMEZONE, 'dd/MM/yyyy HH:mm');
  } catch (error) {
    return String(value);
  }
}

function buildPrintValues(job, catalog) {
  const values = {
    PC_SERIAL: job.pc_serial || 'N/D',
    LOCAL_ACCOUNT: job.local_account || 'N/D',
    DATA_STAMPA: formatTimestamp(job.timestamp),
    MS_EMAIL: job.microsoft_account || 'N/D',
    MS_PASSWORD: job.microsoft_password ||
      (job.microsoft_password_purged ? 'Cancellata dopo ' + MS_PASSWORD_RETENTION_DAYS + ' giorni' : 'N/D'),
    OPERATOR_ID: job.operator_id || 'N/D',
    STORE_ID: job.store_id || 'N/D'
  };

  // Generic software slots 01..07.
  for (let n = 1; n <= 7; n++) {
    const slot = ('0' + n).slice(-2);
    const entry = catalog[slot + 'A'];
    values['APPLICATION_' + slot] = entry ? entry.name : '';
    values['DESCRIPTION_' + slot] = entry ? entry.desc : '';
  }

  // Slot 08: Unieuro Cyber Protection (CONFIG_SOFTWARE row 08A; slot 09 is the office suite).
  const cyberEntry = catalog['08A'];
  values.APPLICATION_08 = cyberEntry ? cyberEntry.name : 'Cyber Security';
  values.DESCRIPTION_08 = cyberEntry ? cyberEntry.desc : 'Protezione avanzata integrata.';
  const cyberInstalled = String(job.cyber).trim().toLowerCase() !== 'no';
  values.CYBER_STATUS = cyberInstalled ? 'Installato' : 'Non richiesto';
  // The status box is printed only when the product was not sold (installed products need no badge).
  values.CYBER_STATUS_DISPLAY = cyberInstalled ? 'none' : 'flex';

  Object.assign(values, buildOfficeValues(job, catalog), buildAntivirusValues(job, catalog));
  return values;
}

function buildOfficeValues(job, catalog) {
  const isMsOffice = String(job.office_suite).toLowerCase() === 'ms_office';
  // Slot 09: 09A = Microsoft 365, 09B = LibreOffice.
  const entry = catalog[isMsOffice ? '09A' : '09B'];
  const values = {
    APPLICATION_09: entry ? entry.name : '',
    DESCRIPTION_09: entry ? entry.desc : '',
    SHOW_OFFICE: 'none',
    OFFICE_KEY: '',
    OFFICE_KEY_DISPLAY: 'none',
    OFFICE_LOGO_URL: ''
  };

  if (isMsOffice) {
    const key = String(job.office_key || '').trim();
    values.SHOW_OFFICE = 'flex';
    values.OFFICE_KEY = key;
    values.OFFICE_KEY_DISPLAY = key !== '' ? 'flex' : 'none';
    values.OFFICE_LOGO_URL = LOGO_BASE_URL + 'logo_office.png';
  } else if (entry && entry.name !== '') {
    values.SHOW_OFFICE = 'flex';
    values.OFFICE_LOGO_URL = LOGO_BASE_URL + 'logo_libreoffice.png';
  }
  return values;
}

function buildAntivirusValues(job, catalog) {
  const type = String(job.antivirus).toLowerCase();
  const profile = Object.prototype.hasOwnProperty.call(ANTIVIRUS_PROFILES, type)
    ? ANTIVIRUS_PROFILES[type]
    : null;
  const entry = catalog[profile ? profile.slot : DEFAULT_ANTIVIRUS_SLOT];
  const values = {
    APPLICATION_10: entry ? entry.name : '',
    DESCRIPTION_10: entry ? entry.desc : '',
    SHOW_AV: 'none',
    AV_KEY: '',
    AV_KEY_DISPLAY: 'none',
    AV_LOGO_URL: ''
  };

  if (profile) {
    const key = String(job.antivirus_key || '').trim();
    values.SHOW_AV = 'flex';
    values.AV_LOGO_URL = LOGO_BASE_URL + profile.logo;
    if (profile.showKey) {
      values.AV_KEY = key;
      values.AV_KEY_DISPLAY = key !== '' ? 'flex' : 'none';
    }
  } else if (entry && entry.name !== '') {
    values.SHOW_AV = 'flex';
    values.AV_LOGO_URL = LOGO_BASE_URL + DEFAULT_ANTIVIRUS_LOGO;
  }
  return values;
}

/**
 * Single-pass placeholder replacement. Values are HTML-escaped and are never
 * re-scanned, so a value containing "{{X}}" or "$&" cannot alter the output.
 */
function renderPrintTemplate(template, values) {
  return template.replace(/\{\{([A-Z0-9_]+)\}\}/g, function (match, name) {
    return Object.prototype.hasOwnProperty.call(values, name)
      ? escapeHtml(values[name])
      : '';
  });
}


// =========================================================================
// 12. HANDLERS: MICROSOFT OAUTH
// =========================================================================
// Flow:
//   1. Client gets a UUID via get_uuid and calls getAuthUrl?session_id=<uuid>.
//   2. Server creates a random one-time "state" bound to that session_id.
//   3. Microsoft redirects to the callback; state is verified and consumed.
//   4. The e-mail is cached for 5 minutes under the session_id.
//   5. Logged-in client calls POST get_microsoft_email { session_id }.

function buildMicrosoftAuthUrl(sessionId) {
  if (typeof sessionId !== 'string' || !UUID_PATTERN.test(sessionId)) {
    throw new AppError('Sessione di autenticazione non valida.');
  }

  const state = Utilities.getUuid();
  CacheService.getScriptCache().put('oauth_state_' + state, sessionId, 600);

  const url = 'https://login.microsoftonline.com/common/oauth2/v2.0/authorize' +
    '?client_id=' + encodeURIComponent(getRequiredSecret('MS_CLIENT_ID')) +
    '&response_type=code' +
    '&redirect_uri=' + encodeURIComponent(getRequiredSecret('APP_URL')) +
    '&state=' + encodeURIComponent(state) +
    '&scope=' + encodeURIComponent('User.Read') +
    '&prompt=login';
  return { url: url };
}

function handleMicrosoftCallback(authCode, errorCode, state) {
  const failure = buildHtmlMessage('Autenticazione non riuscita. Riprova.', false);

  if (typeof state !== 'string' || !UUID_PATTERN.test(state)) {
    return failure;
  }

  // The state is one-time: read it, then remove it immediately.
  const cache = CacheService.getScriptCache();
  const stateKey = 'oauth_state_' + state;
  const sessionId = cache.get(stateKey);
  cache.remove(stateKey);

  if (!sessionId || errorCode || !authCode) {
    return failure;
  }

  const tokenResponse = UrlFetchApp.fetch('https://login.microsoftonline.com/common/oauth2/v2.0/token', {
    method: 'post',
    muteHttpExceptions: true,
    payload: {
      client_id: getRequiredSecret('MS_CLIENT_ID'),
      client_secret: getRequiredSecret('MS_CLIENT_SECRET'),
      grant_type: 'authorization_code',
      code: authCode,
      redirect_uri: getRequiredSecret('APP_URL')
    }
  });
  const tokenData = JSON.parse(tokenResponse.getContentText());
  if (!tokenData.access_token) {
    return failure;
  }

  const graphResponse = UrlFetchApp.fetch('https://graph.microsoft.com/v1.0/me', {
    headers: { Authorization: 'Bearer ' + tokenData.access_token },
    muteHttpExceptions: true
  });
  if (graphResponse.getResponseCode() !== 200) {
    return failure;
  }

  const profile = JSON.parse(graphResponse.getContentText());
  const email = profile.userPrincipalName || profile.mail;
  if (!email) {
    return failure;
  }

  cache.put('msa_email_' + sessionId, email, 300);
  return buildHtmlMessage('Autenticazione completata. Puoi chiudere questa finestra.', true);
}

function handleGetMicrosoftEmail(payload) {
  const sessionId = payload.session_id;
  if (typeof sessionId !== 'string' || !UUID_PATTERN.test(sessionId)) {
    throw new AppError('Sessione di autenticazione non valida.');
  }
  const cache = CacheService.getScriptCache();
  const key = 'msa_email_' + sessionId;
  const email = cache.get(key);
  if (email) {
    cache.remove(key);   // single use
  }
  return { email: email || null };
}


// =========================================================================
// 13. HANDLERS: OCR (Google Cloud Vision)
// =========================================================================
// NOTE: handleOcrRequest was not present in the uploaded file. This is a
// minimal implementation. If you have your own version, keep it, but make
// sure it requires a session and uses the quota logic below.

function getOcrMonthKey() {
  return 'ocr_usage_' + Utilities.formatDate(new Date(), TIMEZONE, 'yyyy-MM');
}

function getOcrStatus() {
  const used = parseInt(PropertiesService.getScriptProperties().getProperty(getOcrMonthKey()) || '0', 10);
  return {
    used: used,
    limit: OCR_MONTHLY_SAFE_LIMIT,
    remaining: Math.max(0, OCR_MONTHLY_SAFE_LIMIT - used)
  };
}

/** Atomically reserves one OCR call from the monthly quota. */
function reserveOcrQuota() {
  return withScriptLock(function () {
    const props = PropertiesService.getScriptProperties();
    const usageKey = getOcrMonthKey();
    const used = parseInt(props.getProperty(usageKey) || '0', 10);
    if (used >= OCR_MONTHLY_SAFE_LIMIT) {
      throw new AppError('Limite mensile OCR raggiunto.');
    }
    props.setProperty(usageKey, String(used + 1));
    return used + 1;
  });
}

function handleOcrRequest(payload, session) {
  const imageData = String(payload.image_data || '')
    .replace(/^data:image\/[a-zA-Z0-9.+\-]+;base64,/, '');

  if (!imageData || imageData.length > OCR_MAX_IMAGE_LENGTH) {
    throw new AppError('Immagine mancante o troppo grande.');
  }
  if (!/^[A-Za-z0-9+\/=\s]+$/.test(imageData)) {
    throw new AppError('Formato immagine non valido.');
  }

  const used = reserveOcrQuota();   // reserved before the call (conservative)

  const response = UrlFetchApp.fetch('https://vision.googleapis.com/v1/images:annotate', {
    method: 'post',
    contentType: 'application/json',
    headers: { 'X-Goog-Api-Key': getRequiredSecret('VISION_API_KEY') },
    muteHttpExceptions: true,
    payload: JSON.stringify({
      requests: [{
        image: { content: imageData },
        features: [{ type: 'DOCUMENT_TEXT_DETECTION' }]
      }]
    })
  });
  if (response.getResponseCode() !== 200) {
    throw new Error('Vision API returned HTTP ' + response.getResponseCode());
  }

  const result = JSON.parse(response.getContentText());
  const annotation = result.responses && result.responses[0] && result.responses[0].fullTextAnnotation;
  writeAuditLog(session.operatorId, 'ocr', '-', 'SUCCESS');
  return {
    text: annotation ? annotation.text : '',
    used: used,
    limit: OCR_MONTHLY_SAFE_LIMIT,
    remaining: Math.max(0, OCR_MONTHLY_SAFE_LIMIT - used)
  };
}


// =========================================================================
// 14. DATA RETENTION & ERASURE
// =========================================================================

/**
 * Deletes every record older than RETENTION_MONTHS. Meant to run from a daily
 * time trigger (see installRetentionTrigger). The audit log only stores the
 * number of deleted rows, never customer data.
 */
function purgeExpiredRecords() {
  const cutoff = new Date();
  cutoff.setMonth(cutoff.getMonth() - RETENTION_MONTHS);

  const deletedCount = withScriptLock(function () {
    const sheet = getSheetOrThrow(SHEET_DATA);
    const data = sheet.getDataRange().getValues();
    let deleted = 0;

    // Bottom-up so that deleting a row does not shift the rows still to check.
    for (let i = data.length - 1; i > 0; i--) {
      const recordDate = new Date(data[i][DATA_COL.TIMESTAMP]);
      if (!isNaN(recordDate.getTime()) && recordDate < cutoff) {
        sheet.deleteRow(i + 1);
        deleted++;
      }
    }
    return deleted;
  });

  writeAuditLog('system', 'retention_purge', '-', 'DELETED:' + deletedCount);

  // Same nightly trigger: jobs never finished
  try {
    purgeUnfinishedJobs();
  } catch (error) {
    writeAuditLog('system', 'unfinished_job_purge', '-', 'ERROR');
  }

  // Same nightly trigger: customer Microsoft passwords older than MS_PASSWORD_RETENTION_DAYS
  try {
    purgeExpiredMsPasswords();
  } catch (error) {
    writeAuditLog('system', 'ms_password_purge', '-', 'ERROR');
  }

  // Same nightly trigger: keeps AUDIT_LOG small
  purgeOldAuditLog();
  // Same nightly trigger: old provisioning logs on Drive
  try {
    purgeOldProvisioningLogs();
  } catch (error) {
    writeAuditLog('system', 'log_purge', '-', 'ERROR');
  }
  try {
    purgeOldLogQuotaCounters();
  } catch (error) {
    writeAuditLog('system', 'log_quota_purge', '-', 'ERROR');
  }
  return deletedCount;
}

function isJobExpiryEnabled() {
  return getSecret('JOB_EXPIRY_ENABLED') === 'true';
}

/** Epoch ms of the last sign of life of a job: registration, new password, "Prepara ripristino". */
function getJobLastActivity(row) {
  const created = new Date(row[DATA_COL.TIMESTAMP]).getTime();
  const armedUntil = Number(row[DATA_COL.ARMED_UNTIL]) || 0;
  return Math.max(isNaN(created) ? 0 : created, Number(row[DATA_COL.MS_PASSWORD_SET_AT]) || 0,
    armedUntil - ARM_HOURS_ON_REGISTRATION * 3600 * 1000);
}

/**
 * Deletes the jobs without activity for UNFINISHED_JOB_RETENTION_DAYS. Rows already marked JOB_DONE_AT
 * (report never printed) always expire; the others only when JOB_EXPIRY_ENABLED is on.
 */
function purgeUnfinishedJobs() {
  const cutoff = Date.now() - UNFINISHED_JOB_RETENTION_DAYS * 24 * 3600 * 1000;
  const expireAll = isJobExpiryEnabled();

  const deletedCount = withScriptLock(function () {
    const sheet = getSheetOrThrow(SHEET_DATA);
    const data = sheet.getDataRange().getValues();
    let deleted = 0;
    for (let i = data.length - 1; i > 0; i--) {
      const row = data[i];
      if (TEST_VM_SERIALS.indexOf(String(row[DATA_COL.PC_SERIAL]).trim().toUpperCase()) !== -1) {
        continue;
      }
      const lastActivity = getJobLastActivity(row);
      const canExpire = expireAll || Number(row[DATA_COL.JOB_DONE_AT]) > 0;
      if (canExpire && lastActivity > 0 && lastActivity < cutoff) {
        sheet.deleteRow(i + 1);
        deleted++;
      }
    }
    return deleted;
  });

  writeAuditLog('system', 'unfinished_job_purge', '-', 'DELETED:' + deletedCount);
  return deletedCount;
}

// ---- Provisioning logs on Drive -----------------------------------------

// Daily caps on log uploads (see PROVISIONING_LOG_DAILY_MAX_BYTES). Counters live in Script Properties,
// one key per day, under the script lock; keys of past days are removed by the nightly job.
function reserveLogUploadQuota(serial, bytes) {
  const day = Utilities.formatDate(new Date(), TIMEZONE, 'yyyyMMdd');
  const data = getSheetOrThrow(SHEET_DATA).getDataRange().getValues();
  const isKnown = findRecordRow(data, serial) !== -1 || TEST_VM_SERIALS.indexOf(serial) !== -1;

  withScriptLock(function () {
    const props = PropertiesService.getScriptProperties();
    const bytesKey = 'logq_' + day + '_bytes';
    const serialKey = 'logq_' + day + '_s_' + computeHmacHex(serial, 'log-quota').slice(0, 16);
    const unknownKey = 'logq_' + day + '_unknown';
    const usedBytes = parseInt(props.getProperty(bytesKey) || '0', 10);
    const serialUploads = parseInt(props.getProperty(serialKey) || '0', 10);
    const unknownUploads = parseInt(props.getProperty(unknownKey) || '0', 10);

    let refusal = null;
    if (usedBytes + bytes > PROVISIONING_LOG_DAILY_MAX_BYTES) {
      refusal = 'DAILY_BYTES';
    } else if (serialUploads >= PROVISIONING_LOG_MAX_UPLOADS_PER_SERIAL && TEST_VM_SERIALS.indexOf(serial) === -1) {
      refusal = 'SERIAL_UPLOADS';
    } else if (!isKnown && unknownUploads >= PROVISIONING_LOG_MAX_UNKNOWN_UPLOADS) {
      refusal = 'UNKNOWN_UPLOADS';
    }
    if (refusal) {
      writeAuditLogThrottled('log_quota_' + refusal, 3600, 'powershell', 'upload_logs', serial, 'QUOTA:' + refusal);
      if (refusal !== 'SERIAL_UPLOADS') {
        sendSecurityAlert('log_quota_' + refusal, 21600,
          'Caricamento dei log rifiutato (' + refusal + '): troppi log oggi. Se non è un giorno di molte installazioni, la chiave della chiavetta può essere in mano a qualcun altro.');
      }
      throw new AppError('Limite giornaliero dei log raggiunto.');
    }

    const update = {};
    update[bytesKey] = String(usedBytes + bytes);
    update[serialKey] = String(serialUploads + 1);
    if (!isKnown) {
      update[unknownKey] = String(unknownUploads + 1);
    }
    props.setProperties(update);
  });
}

// Removes the log quota counters of past days (called by the nightly job).
function purgeOldLogQuotaCounters() {
  const today = 'logq_' + Utilities.formatDate(new Date(), TIMEZONE, 'yyyyMMdd') + '_';
  const props = PropertiesService.getScriptProperties();
  Object.keys(props.getProperties()).forEach(function (key) {
    if (key.indexOf('logq_') === 0 && key.indexOf(today) !== 0) {
      props.deleteProperty(key);
    }
  });
}
// Phase 3 of every PC uploads its (already sanitized) logs at the end, so problem machines
// can be analysed later without a USB stick. One subfolder per run:
//   AvvioPC_Logs/<yyyy-MM-dd_HHmmss>_<SERIAL>_<OUTCOME>/phaseN.log

function getProvisioningLogRoot() {
  const props = PropertiesService.getScriptProperties();
  const id = props.getProperty('PROVISIONING_LOG_FOLDER_ID');
  if (id) {
    try {
      const folder = DriveApp.getFolderById(id);
      if (!folder.isTrashed()) {
        return folder;
      }
    } catch (error) {
      // Folder deleted by hand: create it again below.
    }
  }
  const folder = DriveApp.createFolder(PROVISIONING_LOG_FOLDER);
  props.setProperty('PROVISIONING_LOG_FOLDER_ID', folder.getId());
  return folder;
}

function handleLogUpload(payload) {
  const serial = normalizeSerial(payload.serial);
  const outcome = String(payload.outcome || 'UNKNOWN').toUpperCase().replace(/[^A-Z0-9_]/g, '').slice(0, 24) || 'UNKNOWN';
  const files = Array.isArray(payload.files) ? payload.files : [];
  if (files.length === 0 || files.length > PROVISIONING_LOG_MAX_FILES) {
    throw new AppError('Numero di file non valido.');
  }

  let totalBytes = 0;
  const blobs = files.map(function (file) {
    const name = String(file.name || '').replace(/[^A-Za-z0-9._\-]/g, '_').slice(0, 64);
    if (!/\.(log|txt|json)$/i.test(name)) {
      throw new AppError('Tipo di file non ammesso.');
    }
    const bytes = Utilities.base64Decode(String(file.content || ''));
    totalBytes += bytes.length;
    if (totalBytes > PROVISIONING_LOG_MAX_BYTES) {
      throw new AppError('Log troppo grandi.');
    }
    return Utilities.newBlob(bytes, 'text/plain', name);
  });

  reserveLogUploadQuota(serial, totalBytes);

  const stamp = Utilities.formatDate(new Date(), 'Europe/Rome', 'yyyy-MM-dd_HHmmss');
  const folderName = stamp + '_' + serial.replace(/[^A-Z0-9\-]/g, '_') + '_' + outcome;
  const folder = getProvisioningLogRoot().createFolder(folderName);
  blobs.forEach(function (blob) {
    folder.createFile(blob);
  });

  writeAuditLog('powershell', 'upload_logs', serial, 'FILES:' + blobs.length);
  return { message: 'Log salvati.', folder: folderName };
}

// ---- Reading the logs (developer PC, LOG_READER_KEY) ---------------------
// list_logs: run folders of the last N days, newest first, each with outcome and an automatic
// triage (ERROR/WARNING lines and known symptoms), so problem runs stand out without downloading.
// get_logs: every file of one run folder, base64 (bytes kept as uploaded).

const LOG_FOLDER_NAME_PATTERN = /^\d{4}-\d{2}-\d{2}_\d{6}_[A-Za-z0-9_\-]{1,100}$/;
const LOG_LIST_MAX = 100;
const LOG_TRIAGE_MAX_LINES = 12;

// Known symptoms: [regex on a log line, short Italian label]
const LOG_SYMPTOMS = [
  [/reti visibili: 0/, 'Wi-Fi: nessuna rete trovata nella ricerca'],
  [/Nessuna rete Wi-Fi con accesso a internet/, 'Wi-Fi: nessuna connessione'],
  [/Dati non pronti/, 'Database non raggiunto in fase 0/1'],
  [/FIREWALL\].*(STILL BLOCKED|HTTPS check failed)/, 'Firewall in uscita non riaperto al primo colpo'],
  [/\[ RESCUE\s*\].*non rimosso/, 'Antivirus dimostrativo non rimosso in automatico'],
  [/Ricerca vuota: provo/, 'Wi-Fi: ricerca vuota, collegamento tentato lo stesso']
];

function parseLogFolderName(name) {
  // <yyyy-MM-dd_HHmmss>_<SERIAL>_<OUTCOME>; OUTCOME may be VMTEST_<X>
  const parts = name.split('_');
  const stamp = parts.slice(0, 2).join('_');
  let outcome = parts.length > 3 ? parts[parts.length - 1] : 'UNKNOWN';
  let serialEnd = parts.length - 1;
  if (parts.length > 4 && parts[parts.length - 2] === 'VMTEST') {
    outcome = 'VMTEST_' + outcome;
    serialEnd--;
  }
  return { stamp: stamp, serial: parts.slice(2, serialEnd).join('_'), outcome: outcome };
}

function triageLogText(fileName, text, triage) {
  text.split(/\r?\n/).forEach(function (line) {
    if (/\[ ERROR\s*\]/.test(line)) {
      triage.errors++;
      if (triage.lines.length < LOG_TRIAGE_MAX_LINES) triage.lines.push(fileName + ': ' + line.trim());
    } else if (/\[ WARNING\s*\]/.test(line)) {
      triage.warnings++;
      if (triage.lines.length < LOG_TRIAGE_MAX_LINES) triage.lines.push(fileName + ': ' + line.trim());
    }
    LOG_SYMPTOMS.forEach(function (symptom) {
      if (symptom[0].test(line) && triage.symptoms.indexOf(symptom[1]) === -1) {
        triage.symptoms.push(symptom[1]);
      }
    });
    const version = line.match(/Versione script: (\S+)/);
    if (version && triage.versions.indexOf(version[1]) === -1) triage.versions.push(version[1]);
    const arch = line.match(/Processore: (\S+)|Architettura del processore: (\S+)/);
    if (arch && !triage.arch) triage.arch = arch[1] || arch[2];
  });
}

function handleLogList(payload) {
  const days = Math.min(Math.max(parseInt(payload.days, 10) || 7, 1), PROVISIONING_LOG_RETENTION_DAYS);
  const limit = Math.min(Math.max(parseInt(payload.limit, 10) || 30, 1), LOG_LIST_MAX);
  const serialFilter = String(payload.serial || '').toUpperCase().replace(/[^A-Z0-9_\-]/g, '');
  const outcomeFilter = String(payload.outcome || '').toUpperCase().replace(/[^A-Z_]/g, '');
  const withTriage = payload.triage !== false;
  const cutoff = new Date(Date.now() - days * 24 * 60 * 60 * 1000);

  const found = [];
  const folders = getProvisioningLogRoot().getFolders();
  while (folders.hasNext()) {
    const folder = folders.next();
    const name = folder.getName();
    if (folder.getDateCreated() < cutoff || !LOG_FOLDER_NAME_PATTERN.test(name)) continue;
    const info = parseLogFolderName(name);
    if (serialFilter && info.serial.indexOf(serialFilter) === -1) continue;
    if (outcomeFilter && info.outcome.indexOf(outcomeFilter) === -1) continue;
    found.push({ folder: folder, name: name, info: info });
  }
  found.sort(function (a, b) { return a.name < b.name ? 1 : -1; });

  const runs = found.slice(0, limit).map(function (entry) {
    const run = {
      folder: entry.name,
      stamp: entry.info.stamp,
      serial: entry.info.serial,
      outcome: entry.info.outcome,
      files: []
    };
    const triage = { errors: 0, warnings: 0, symptoms: [], versions: [], arch: '', lines: [] };
    const files = entry.folder.getFiles();
    while (files.hasNext()) {
      const file = files.next();
      run.files.push({ name: file.getName(), size: file.getSize() });
      if (withTriage && /\.log$/i.test(file.getName())) {
        triageLogText(file.getName(), file.getBlob().getDataAsString(), triage);
      }
    }
    run.files.sort(function (a, b) { return a.name < b.name ? -1 : 1; });
    if (withTriage) run.triage = triage;
    return run;
  });

  writeAuditLog('log_reader', 'list_logs', serialFilter || '-', 'RUNS:' + runs.length);
  return { total: found.length, days: days, runs: runs };
}

function handleLogFetch(payload) {
  const name = String(payload.folder || '');
  if (!LOG_FOLDER_NAME_PATTERN.test(name)) {
    throw new AppError('Nome della cartella non valido.');
  }
  const matches = getProvisioningLogRoot().getFoldersByName(name);
  if (!matches.hasNext()) {
    throw new AppError('Cartella dei log non trovata.');
  }
  const folder = matches.next();
  let totalBytes = 0;
  const out = [];
  const files = folder.getFiles();
  while (files.hasNext()) {
    const file = files.next();
    const bytes = file.getBlob().getBytes();
    totalBytes += bytes.length;
    if (totalBytes > PROVISIONING_LOG_MAX_BYTES) {
      throw new AppError('Log troppo grandi.');
    }
    out.push({ name: file.getName(), size: bytes.length, content: Utilities.base64Encode(bytes) });
  }
  writeAuditLog('log_reader', 'get_logs', parseLogFolderName(name).serial, 'FILES:' + out.length);
  return { folder: name, files: out };
}

/** Moves to the Drive trash the log folders older than PROVISIONING_LOG_RETENTION_DAYS. */
function purgeOldProvisioningLogs() {
  const cutoff = new Date(Date.now() - PROVISIONING_LOG_RETENTION_DAYS * 24 * 60 * 60 * 1000);
  const folders = getProvisioningLogRoot().getFolders();
  let removed = 0;
  while (folders.hasNext()) {
    const folder = folders.next();
    if (folder.getDateCreated() < cutoff) {
      folder.setTrashed(true);
      removed++;
    }
  }
  writeAuditLog('system', 'log_purge', '-', 'DELETED:' + removed);
  return removed;
}

/** Erasure on request: removes every log folder of one serial. */
function eraseProvisioningLogs(serial) {
  const tag = '_' + serial.replace(/[^A-Z0-9\-]/g, '_') + '_';
  const folders = getProvisioningLogRoot().getFolders();
  let removed = 0;
  while (folders.hasNext()) {
    const folder = folders.next();
    if (folder.getName().indexOf(tag) !== -1) {
      folder.setTrashed(true);
      removed++;
    }
  }
  return removed;
}

/**
 * Deletes the AUDIT_LOG rows older than AUDIT_LOG_RETENTION_DAYS. Rows are appended in
 * chronological order, so the old ones are a block at the top and go in one deleteRows call.
 */
function purgeOldAuditLog() {
  const cutoff = new Date(Date.now() - AUDIT_LOG_RETENTION_DAYS * 24 * 60 * 60 * 1000);

  return withScriptLock(function () {
    const sheet = SpreadsheetApp.getActiveSpreadsheet().getSheetByName(SHEET_AUDIT_LOG);
    if (!sheet || sheet.getLastRow() < 2) {
      return 0;
    }

    const timestamps = sheet.getRange(2, 1, sheet.getLastRow() - 1, 1).getValues();
    let oldRows = 0;
    while (oldRows < timestamps.length) {
      const rowDate = new Date(timestamps[oldRows][0]);
      if (isNaN(rowDate.getTime()) || rowDate >= cutoff) {
        break;
      }
      oldRows++;
    }

    // Sheets refuses to delete every non-frozen row: the newest row always stays
    oldRows = Math.min(oldRows, timestamps.length - 1);
    if (oldRows > 0) {
      sheet.deleteRows(2, oldRows);
    }
    return oldRows;
  });
}

/** Run once from the menu: schedules purgeExpiredRecords every day at 03:00. */
function installRetentionTrigger() {
  const ui = SpreadsheetApp.getUi();

  ScriptApp.getProjectTriggers().forEach(function (trigger) {
    if (trigger.getHandlerFunction() === 'purgeExpiredRecords') {
      ScriptApp.deleteTrigger(trigger);
    }
  });
  ScriptApp.newTrigger('purgeExpiredRecords')
    .timeBased()
    .everyDays(1)
    .atHour(3)
    .create();

  writeAuditLog('admin', 'retention_trigger', '-', 'INSTALLED');
  ui.alert('Pulizia automatica attiva',
    isJobExpiryEnabled()
      ? 'Ogni notte vengono eliminati i lavori mai conclusi, fermi da ' + UNFINISHED_JOB_RETENTION_DAYS + ' giorni.'
      : 'Ogni notte vengono eliminati i record piu\' vecchi di ' + RETENTION_MONTHS + ' mesi. Per eliminare anche i ' +
        'lavori mai conclusi dopo ' + UNFINISHED_JOB_RETENTION_DAYS + ' giorni: proprieta\' script JOB_EXPIRY_ENABLED = true.',
    ui.ButtonSet.OK);
}

/**
 * Erasure on customer request: removes every record of a PC serial,
 * whichever store registered it.
 */
function eraseCustomerDataFromMenu() {
  const ui = SpreadsheetApp.getUi();
  const answer = ui.prompt('Elimina dati cliente', 'Numero seriale del PC:', ui.ButtonSet.OK_CANCEL);
  if (answer.getSelectedButton() !== ui.Button.OK) {
    return;
  }

  let serial;
  try {
    serial = normalizeSerial(answer.getResponseText());
  } catch (error) {
    ui.alert('Seriale non valido.');
    return;
  }

  const confirmation = ui.alert('Conferma eliminazione',
    'Eliminare definitivamente tutti i dati registrati per il seriale ' + serial + '?',
    ui.ButtonSet.YES_NO);
  if (confirmation !== ui.Button.YES) {
    return;
  }

  const deleted = withScriptLock(function () {
    const sheet = getSheetOrThrow(SHEET_DATA);
    const data = sheet.getDataRange().getValues();
    let count = 0;
    for (let i = data.length - 1; i > 0; i--) {
      if (String(data[i][DATA_COL.PC_SERIAL]).trim().toUpperCase() === serial) {
        sheet.deleteRow(i + 1);
        count++;
      }
    }
    return count;
  });

  let logFolders = 0;
  try {
    logFolders = eraseProvisioningLogs(serial);
  } catch (error) {
    logFolders = 0;
  }

  writeAuditLog('admin', 'erase_customer_data', serial, 'DELETED:' + deleted + ' LOGS:' + logFolders);
  ui.alert((deleted > 0 ? 'Eliminati ' + deleted + ' record.' : 'Nessun record trovato per questo seriale.') +
    (logFolders > 0 ? '\nCartelle di log eliminate: ' + logFolders + '.' : ''));
}


// =========================================================================
// 15. SPREADSHEET ADMIN TOOLS (custom menu)
// =========================================================================

function onOpen() {
  SpreadsheetApp.getUi()
    .createMenu('AvvioPC Tools')
    .addItem('Genera Hash PIN', 'generatePinHashFromPrompt')
    .addItem('Genera chiave demone per negozio', 'generateStoreDaemonKeyFromPrompt')
    .addItem('Genera chiave chiavetta per negozio', 'generateStoreStickKeyFromPrompt')
    .addSeparator()
    .addItem('Aggiorna formato cifratura', 'runEncryptionUpgradeFromMenu')
    .addItem('Ruota chiavi di cifratura', 'runKeyRotationFromMenu')
    .addSeparator()
    .addItem('Elimina dati cliente (per seriale)', 'eraseCustomerDataFromMenu')
    .addItem('Attiva pulizia automatica dati', 'installRetentionTrigger')
    .addToUi();
}

/** Menu: shows the print daemon key of one store, to type into its config.json (installer wizard). */
function generateStoreDaemonKeyFromPrompt() {
  const ui = SpreadsheetApp.getUi();
  const answer = ui.prompt(
    'Chiave demone per negozio',
    'ID del negozio (lo stesso "store_id" del config.json del demone):',
    ui.ButtonSet.OK_CANCEL
  );
  if (answer.getSelectedButton() !== ui.Button.OK) {
    return;
  }
  let storeId;
  try {
    storeId = normalizeStoreId(answer.getResponseText());
  } catch (error) {
    ui.alert('Errore', 'ID negozio non valido.', ui.ButtonSet.OK);
    return;
  }
  writeAuditLog('admin', 'store_daemon_key_shown', storeId, 'SUCCESS');
  ui.alert(
    'Chiave del negozio ' + storeId,
    'Copia questa chiave nel campo "daemon_key" del demone di stampa del negozio ' + storeId +
    ' (reinstallando il demone o modificando config.json):\n\n' + deriveStoreDaemonKey(storeId) +
    '\n\nFunziona solo per questo negozio. Non mandarla in chat o per email: dettala o copiala sul posto.',
    ui.ButtonSet.OK
  );
}

// For a test ppkg or a stick made by hand: the key goes in AvvioPC_Negozio.ini on the stick root.
function generateStoreStickKeyFromPrompt() {
  const ui = SpreadsheetApp.getUi();
  const answer = ui.prompt('Chiave chiavetta per negozio', 'ID del negozio:', ui.ButtonSet.OK_CANCEL);
  if (answer.getSelectedButton() !== ui.Button.OK) {
    return;
  }
  let storeId;
  try {
    storeId = normalizeStoreId(answer.getResponseText());
  } catch (error) {
    ui.alert('Errore', 'ID negozio non valido.', ui.ButtonSet.OK);
    return;
  }
  writeAuditLog('admin', 'store_stick_key_shown', storeId, 'SUCCESS');
  ui.alert(
    'Chiave chiavetta del negozio ' + storeId,
    'Nel file AvvioPC_Negozio.ini nella radice della chiavetta:\n\n[Cloud]\nstore_id=' + storeId +
    '\nstick_key=' + deriveStoreStickKey(storeId) +
    '\n\nDi solito non serve: il creatore della chiavetta la ottiene da solo con il codice di abbinamento.',
    ui.ButtonSet.OK
  );
}

function generatePinHashFromPrompt() {
  const ui = SpreadsheetApp.getUi();

  const idResult = ui.prompt(
    'Genera Hash PIN',
    'Inserisci l\'ID dell\'operatore (colonna A del foglio OPERATORS):',
    ui.ButtonSet.OK_CANCEL
  );
  if (idResult.getSelectedButton() !== ui.Button.OK) {
    return;
  }
  const operatorId = normalizeOperatorId(idResult.getResponseText());
  if (!operatorId) {
    ui.alert('Errore', 'ID operatore non valido.', ui.ButtonSet.OK);
    return;
  }

  const pinResult = ui.prompt(
    'Genera Hash PIN',
    'Inserisci il PIN numerico (da 6 a 12 cifre):',
    ui.ButtonSet.OK_CANCEL
  );
  if (pinResult.getSelectedButton() !== ui.Button.OK) {
    return;
  }
  const pin = pinResult.getResponseText().trim();
  if (!/^\d{6,12}$/.test(pin)) {
    ui.alert('Errore', 'Il PIN deve contenere da 6 a 12 cifre.', ui.ButtonSet.OK);
    return;
  }

  ui.alert(
    'Hash generato',
    'Copia questo codice nella colonna del PIN per l\'operatore ' + operatorId + ':\n\n' +
    hashPin(pin, operatorId) +
    '\n\n(L\'hash è valido solo per questo operatore. Il PIN in chiaro non viene salvato.)',
    ui.ButtonSet.OK
  );
}

function runEncryptionUpgradeFromMenu() {
  const ui = SpreadsheetApp.getUi();
  const answer = ui.alert(
    'Aggiorna formato cifratura',
    'Tutti i campi cifrati verranno convertiti al nuovo formato autenticato.\n' +
    'Crea prima una copia del foglio. Continuare?',
    ui.ButtonSet.YES_NO
  );
  if (answer !== ui.Button.YES) {
    return;
  }
  const count = upgradeEncryptionFormat();
  ui.alert('Operazione completata', 'Record aggiornati: ' + count, ui.ButtonSet.OK);
}

function runKeyRotationFromMenu() {
  const ui = SpreadsheetApp.getUi();
  const answer = ui.alert(
    'Ruota chiavi di cifratura',
    'Verranno generate nuove chiavi e tutti i dati cifrati verranno ricifrati.\n' +
    'Crea prima una copia del foglio. Continuare?',
    ui.ButtonSet.YES_NO
  );
  if (answer !== ui.Button.YES) {
    return;
  }
  const count = rotateEncryptionKeys();
  ui.alert('Operazione completata', 'Record ricifrati: ' + count, ui.ButtonSet.OK);
}