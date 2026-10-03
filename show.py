"""Quick peek at the database. Usage:  py show.py auth_events   (or net_events / alerts)"""
import sys
import db

table = sys.argv[1] if len(sys.argv) > 1 else "auth_events"
conn = db.connect()
rows = conn.execute(f"SELECT * FROM {table} ORDER BY id DESC LIMIT 20").fetchall()
print(f"Last {len(rows)} rows of {table}:")
for row in rows:
    print(row)