import click
import duckdb


def load_events(con: duckdb.DuckDBPyConnection, source: str) -> None:
    """Load a JSON Lines file into the table `events`, one row per event.

    Columns come from every event, not a sample, so fields that appear late
    still get a column. Each row gets a unique `event_id`, starting at 1."""
    con.execute("""
        CREATE OR REPLACE TABLE events AS
        SELECT row_number() OVER () AS event_id, *
        FROM read_json(?, format = 'newline_delimited',
                          union_by_name = true,
                          sample_size = -1)
    """, [source])


def summarize(con: duckdb.DuckDBPyConnection, top: int = 10) -> None:
    """Print the number of events and the most common event types.

    An event type is a (Channel, EventID) pair: the same EventID can mean
    different things in different channels."""
    total = con.execute("SELECT count(*) FROM events").fetchone()[0]
    print(f"{total} events\n")
    rows = con.execute("""
        SELECT Channel, EventID, count(*) AS n
        FROM events
        GROUP BY ALL
        ORDER BY n DESC
        LIMIT ?
    """, [top]).fetchall()
    print(f"{'count':>6}  {'EventID':>7}  Channel")
    for channel, event_id, n in rows:
        print(f"{n:>6}  {event_id:>7}  {channel}")


@click.command()
@click.option("--source", type=str, required=True)
@click.option("--db", type=str, required=True)
def main(source: str, db: str) -> None:
    con: duckdb.DuckDBPyConnection = duckdb.connect(db)
    load_events(con, source)
    summarize(con)



if __name__ == "__main__": 
    main()