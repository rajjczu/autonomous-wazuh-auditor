#!/usr/bin/env python3
"""Persistent advisory task queue. Never executes tasks or modifies Wazuh."""
import argparse
import datetime as dt
import json
import os
import sqlite3
from pathlib import Path

BASE = Path('/opt/wazuh-auditor')

def now():
    return dt.datetime.now(dt.timezone.utc)

def connect(base):
    db = sqlite3.connect(base/'database'/'tasks.db', timeout=30)
    db.row_factory = sqlite3.Row
    db.execute('PRAGMA journal_mode=WAL')
    db.execute('PRAGMA synchronous=NORMAL')
    db.executescript('''CREATE TABLE IF NOT EXISTS tasks (
      id TEXT PRIMARY KEY, priority TEXT NOT NULL, status TEXT NOT NULL,
      first_seen TEXT NOT NULL, last_seen TEXT NOT NULL, evidence TEXT NOT NULL,
      next_action TEXT NOT NULL, snooze_until TEXT, note TEXT,
      observations INTEGER NOT NULL DEFAULT 1, present INTEGER NOT NULL DEFAULT 1);
      CREATE TABLE IF NOT EXISTS history (seq INTEGER PRIMARY KEY, time TEXT NOT NULL,
      task_id TEXT NOT NULL, action TEXT NOT NULL, detail TEXT NOT NULL);
      CREATE TABLE IF NOT EXISTS imports (time TEXT PRIMARY KEY);''')
    return db

def event(db, key, action, detail, stamp):
    db.execute('INSERT INTO history(time,task_id,action,detail) VALUES(?,?,?,?)', (stamp,key,action,detail))

def sync(db, report, current):
    stamp = current.isoformat()
    source = dt.datetime.fromisoformat(report['time'])
    age = (current-source).total_seconds()
    if not -60 <= age <= 1800: raise ValueError('Decision report stale or future dated')
    tasks = report['tasks']
    if not isinstance(tasks,list) or not isinstance(report['sources'],dict): raise ValueError('Invalid report schema')
    ids=set()
    for t in tasks:
        if not isinstance(t['id'],str) or not t['id'] or t['id'] in ids or t['priority'] not in ('P1','P2','P3') or not isinstance(t['next_action'],str):
            raise ValueError('Invalid or duplicate task')
        ids.add(t['id'])
    with db:
        if not db.execute('INSERT OR IGNORE INTO imports VALUES(?)',(source.isoformat(),)).rowcount: return False
        for t in tasks:
            key=t['id']; evidence=json.dumps(t.get('evidence'),ensure_ascii=False,sort_keys=True)
            old=db.execute('SELECT * FROM tasks WHERE id=?',(key,)).fetchone()
            if old is None:
                db.execute('INSERT INTO tasks(id,priority,status,first_seen,last_seen,evidence,next_action) VALUES(?,?,?,?,?,?,?)',(key,t['priority'],'OPEN',stamp,stamp,evidence,t['next_action']))
                event(db,key,'CREATED',t['priority'],stamp)
            else:
                status=old['status']; until=old['snooze_until']
                if status=='SNOOZED' and until and current>=dt.datetime.fromisoformat(until): status='OPEN'; until=None
                if status=='RESOLVED': status='OPEN'
                if status!=old['status']: event(db,key,'REOPENED',old['status'],stamp)
                if t['priority']!=old['priority']: event(db,key,'PRIORITY_CHANGED',old['priority']+' -> '+t['priority'],stamp)
                db.execute('UPDATE tasks SET priority=?,status=?,last_seen=?,evidence=?,next_action=?,snooze_until=?,observations=observations+1,present=1 WHERE id=?',(t['priority'],status,stamp,evidence,t['next_action'],until,key))
        # Missing observations are not proof of recovery, even with fresh sources.
        for old in db.execute('SELECT id,present FROM tasks').fetchall():
            if old['id'] not in ids and old['present']:
                db.execute('UPDATE tasks SET present=0 WHERE id=?',(old['id'],))
                event(db,old['id'],'NOT_OBSERVED','Not in latest decision report; not resolved',stamp)
    return True

def change(db,key,status,note,hours=None):
    stamp=now(); until=(stamp+dt.timedelta(hours=hours)).isoformat() if hours else None
    with db:
        if not db.execute('UPDATE tasks SET status=?,note=?,snooze_until=? WHERE id=?',(status,note,until,key)).rowcount: raise ValueError('Unknown task ID')
        event(db,key,status,note,stamp.isoformat())

def listing(db):
    return [dict(r) for r in db.execute('SELECT id,priority,status,present,observations,first_seen,last_seen,snooze_until,note FROM tasks ORDER BY priority,id')]

def main():
    os.umask(0o077)
    p=argparse.ArgumentParser(); p.add_argument('--base',type=Path,default=BASE)
    sub=p.add_subparsers(dest='cmd',required=True)
    sub.add_parser('sync'); sub.add_parser('list'); h=sub.add_parser('history'); h.add_argument('id')
    for cmd in ('snooze','resolve','reopen'):
        s=sub.add_parser(cmd); s.add_argument('id'); s.add_argument('--note',required=True)
        if cmd=='snooze': s.add_argument('--hours',type=int,required=True,choices=range(1,721),metavar='1-720')
    a=p.parse_args(); db=connect(a.base)
    try:
        if a.cmd=='sync':
            imported=sync(db,json.loads((a.base/'reports'/'decision-engine-latest.json').read_text()),now()); print(json.dumps({'imported':imported,'tasks':listing(db)},indent=2,ensure_ascii=False))
        elif a.cmd=='list': print(json.dumps(listing(db),indent=2,ensure_ascii=False))
        elif a.cmd=='history': print(json.dumps([dict(r) for r in db.execute('SELECT * FROM history WHERE task_id=? ORDER BY seq',(a.id,))],indent=2,ensure_ascii=False))
        else: change(db,a.id,{'snooze':'SNOOZED','resolve':'RESOLVED','reopen':'OPEN'}[a.cmd],a.note,getattr(a,'hours',None)); print('OK')
    finally: db.close()
if __name__=='__main__': main()
