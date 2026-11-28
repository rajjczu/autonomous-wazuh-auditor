"""Private monitoring state and durable, semantic notification reservations.

This database is never an approval authority. An uncertain delivery is not replayed.
"""
import json,sqlite3,time
from auditor_common import BASE,canonical,sha

def connect(base=BASE):
    path=base/'database/monitor.db'
    if path.is_symlink():raise ValueError('UNSAFE_MONITOR_DATABASE')
    path.parent.mkdir(parents=True,exist_ok=True,mode=0o700)
    db=sqlite3.connect(path,timeout=10);path.chmod(0o600)
    db.row_factory=sqlite3.Row
    db.execute('PRAGMA journal_mode=WAL');db.execute('PRAGMA synchronous=FULL')
    db.executescript('''CREATE TABLE IF NOT EXISTS state(key TEXT PRIMARY KEY,value TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS notices(key TEXT PRIMARY KEY,time REAL NOT NULL,status TEXT NOT NULL,kind TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS samples(time REAL PRIMARY KEY,value TEXT NOT NULL);''')
    return db

def get(db,key,default=None):
    row=db.execute('SELECT value FROM state WHERE key=?',(key,)).fetchone()
    return json.loads(row[0]) if row else default

def put(db,key,value):
    with db:db.execute('INSERT OR REPLACE INTO state VALUES(?,?)',(key,json.dumps(value,ensure_ascii=False)))

def notice(db,key,kind,send):
    """Reserve before network IO. No duplicate after crash / uncertain Telegram reply."""
    with db:
        inserted=db.execute('INSERT OR IGNORE INTO notices VALUES(?,?,?,?)',(key,time.time(),'SENDING',kind)).rowcount
    if not inserted:return 'ALREADY_RECORDED'
    try:
        result=send()
        if result is False:raise RuntimeError('SEND_FAILED')
        status='SENT'
    except Exception:status='SEND_UNCERTAIN'
    with db:db.execute('UPDATE notices SET status=? WHERE key=?',(status,key))
    return status

def key(kind,value):return kind+':'+sha(canonical(value))
