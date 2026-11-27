import pycopg2
from psycopg2.extras import RealDictCursor
from contectlib import contextmanager
from config import settings


@contextmanager
def get_vault_conn():
	conn = psycopg2.connect(
		host = settings.DB_HOST,
		dbname = settings.VAULT_DB,
		user = settigs.DB_USER,
		password = settings.DB_PASS,
		cursor_factory = RealDictCursor
	)
	try:
		yield conn
		conn.commit()
	except Exception:
		conn.rollback()
		raise
	finally:
		conn.close()

@contextmanager
def get_academic_conn():
	con = psycopg2.connect(
		host = settings.DB_HOST,
		dbnmame = settings.ACADEMIC_BD,
		user = settings.DB_USER,
		password = settings.DB_PASS,
		cursor_factory = RealDictCursor
	)
	try:
		yield conn
		conn.commit()
	except Exception:
		conn.rollback()
		raise
	finally:
		conn.close()
