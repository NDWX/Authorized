using System;
using System.Collections.Generic;
using System.Data.SQLite;
using System.IO;
using System.Linq;
using System.Threading.Tasks;
using Pug.Application.Data;
using Pug.Application.Security;
using Pug.Authorize.Data.SqlLite;
using Pug.Effable;
using Xunit;

namespace Pug.Authorized.Data.SqlLite.Tests;

/// <summary>
/// The SQLite store's schema upgrade scripts must create a working database, and version 2 must convert the
/// last-update timestamps that version 1.1.0 of the store wrote as text into the number the store now reads.
/// </summary>
/// <remarks>
/// Each test uses a database file of its own, deleted when the test finishes.
/// </remarks>
public sealed class SqliteSchemaUpgradeTests : IDisposable
{
	private static readonly NounQualifier Document = new () { Domain = "DEFAULT", Type = "DOCUMENT", Identifier = "DOCUMENT1" };

	private static readonly Reference Administrator = new () { Type = SubjectTypes.User, Identifier = "ADMINISTRATOR" };

	// The text below is exactly what version 1.1.0 of the store wrote for each instant, as a probe against the
	// published 1.1.0 package showed: UTC, a 'Z' suffix, and the fraction trimmed of trailing zeros, with no fraction
	// at all when it is zero.
	private static readonly (string Text, DateTime Expected)[] VersionOneOneZeroTimestamps =
	{
		( "2026-12-23 01:02:03Z", new DateTime( 2026, 12, 23, 1, 2, 3, DateTimeKind.Utc ) ),
		( "2025-11-18 01:02:03.5Z", new DateTime( 2025, 11, 18, 1, 2, 3, DateTimeKind.Utc ).AddTicks( 5000000 ) ),
		( "2024-10-14 01:02:03.1234567Z", new DateTime( 2024, 10, 14, 1, 2, 3, DateTimeKind.Utc ).AddTicks( 1234567 ) ),
		( "2023-09-10 01:02:03.0000001Z", new DateTime( 2023, 9, 10, 1, 2, 3, DateTimeKind.Utc ).AddTicks( 1 ) ),
		// strftime would round this fraction up into the next second, which the script must not do
		( "2022-08-06 23:59:59.9999999Z", new DateTime( 2022, 8, 6, 23, 59, 59, DateTimeKind.Utc ).AddTicks( 9999999 ) )
	};

	private readonly string _location = Path.Combine( Path.GetTempPath(), $"pug-authorized-{Guid.NewGuid():N}.sqlite" );

	private string ConnectionString => $"data source={_location}";

	public void Dispose()
	{
		// System.Data.SQLite pools connections, and a pooled connection keeps the file open
		SQLiteConnection.ClearAllPools();
		File.Delete( _location );
	}

	[Fact]
	public void ScriptsFromTheFirstVersionShouldCreateTheTableAndConvertNothing()
	{
		AuthorizationDataStore dataStore = new ( ConnectionString, SQLiteFactory.Instance );

		RunScripts( dataStore.GetSchemaUpgradeScripts() );

		Assert.Equal( 0L, ExecuteScalar( "select count(*) from authorizations" ) );
	}

	[Fact]
	public async Task VersionTwoShouldConvertTextLastUpdateTimestamps()
	{
		AuthorizationDataStore.Create( _location );
		AuthorizationDataStore dataStore = new ( ConnectionString, SQLiteFactory.Instance );

		await InsertEntriesWrittenByVersionOneOneZeroAsync( dataStore );

		RunScripts( dataStore.GetSchemaUpgradeScripts( 1 ) );

		Assert.Equal( 0L, ExecuteScalar( "select count(*) from authorizations where typeof(lastUpdateTimestamp) <> 'integer'" ) );

		IDictionary<string, DateTime> lastUpdates = await ReadLastUpdatesAsync( dataStore );

		Assert.All(
				VersionOneOneZeroTimestamps.Select( ( timestamp, index ) => ( timestamp.Expected, Actual: lastUpdates[$"USER{index}"] ) ),
				pair =>
				{
					Assert.Equal( pair.Expected, pair.Actual );
					Assert.Equal( DateTimeKind.Utc, pair.Actual.Kind );
				}
			);
	}

	[Fact]
	public async Task RunningVersionTwoAgainShouldChangeNothing()
	{
		AuthorizationDataStore.Create( _location );
		AuthorizationDataStore dataStore = new ( ConnectionString, SQLiteFactory.Instance );

		await InsertEntriesWrittenByVersionOneOneZeroAsync( dataStore );

		RunScripts( dataStore.GetSchemaUpgradeScripts( 1 ) );
		object[] once = ReadLastUpdateColumn();

		RunScripts( dataStore.GetSchemaUpgradeScripts( 1 ) );

		Assert.Equal( once, ReadLastUpdateColumn() );
	}

	/// <summary>
	/// Inserts one entry for each of <see cref="VersionOneOneZeroTimestamps"/>, for subjects USER0, USER1 and so on.
	/// The store writes each entry as this version does, and the last-update column is then overwritten with the
	/// text version 1.1.0 wrote.
	/// </summary>
	private async Task InsertEntriesWrittenByVersionOneOneZeroAsync( AuthorizationDataStore dataStore )
	{
		using( AuthorizationDataSession session = dataStore.GetSession() )
		{
			for( int index = 0; index < VersionOneOneZeroTimestamps.Length; index++ )
			{
				DateTime timestamp = VersionOneOneZeroTimestamps[index].Expected;

				await session.InsertAsync(
						SqliteTestContext.Purpose, Document, new Noun { Type = SubjectTypes.User, Identifier = $"USER{index}" },
						new AccessControlEntry
						{
							Identifier = $"ENTRY{index}",
							Definition = new AccessControlEntryDefinition
							{
								Action = "READ", Permissions = Permissions.Allowed,
								Context = Array.Empty<AccessControlContextEntry>()
							},
							Registration = new ActionContext<Reference> { Actor = Administrator, Timestamp = timestamp },
							LastUpdate = new ActionContext<Reference> { Actor = Administrator, Timestamp = timestamp }
						}
					);
			}
		}

		using SQLiteConnection connection = OpenConnection();

		for( int index = 0; index < VersionOneOneZeroTimestamps.Length; index++ )
		{
			using SQLiteCommand command = connection.CreateCommand();

			command.CommandText = "update authorizations set lastUpdateTimestamp = @text where identifier = @identifier";
			command.Parameters.AddWithValue( "@text", VersionOneOneZeroTimestamps[index].Text );
			command.Parameters.AddWithValue( "@identifier", $"ENTRY{index}" );
			command.ExecuteNonQuery();
		}

		Assert.Equal( (long)VersionOneOneZeroTimestamps.Length,
					ExecuteScalar( "select count(*) from authorizations where typeof(lastUpdateTimestamp) = 'text'" ) );
	}

	private static async Task<IDictionary<string, DateTime>> ReadLastUpdatesAsync( AuthorizationDataStore dataStore )
	{
		using AuthorizationDataSession session = dataStore.GetSession();

		IDictionary<Noun, IEnumerable<AccessControlEntry>> lists =
			await session.GetAccessControlListsAsync( SqliteTestContext.Purpose, Document );

		return lists.ToDictionary( list => list.Key.Identifier, list => list.Value.Single().LastUpdate.Timestamp );
	}

	private void RunScripts( IEnumerable<SchemaUpgradeScript> scripts )
	{
		using SQLiteConnection connection = OpenConnection();

		foreach( SchemaUpgradeScript script in scripts.OrderBy( x => x.SchemaVersion ).ThenBy( x => x.Sequence ) )
		{
			using SQLiteCommand command = connection.CreateCommand();

			command.CommandText = script.UpgradeScript.Script;
			command.ExecuteNonQuery();
		}
	}

	private object[] ReadLastUpdateColumn()
	{
		using SQLiteConnection connection = OpenConnection();
		using SQLiteCommand command = connection.CreateCommand();

		command.CommandText = "select lastUpdateTimestamp from authorizations order by identifier";

		using SQLiteDataReader reader = command.ExecuteReader();

		List<object> values = new ();

		while( reader.Read() )
			values.Add( reader.GetValue( 0 ) );

		return values.ToArray();
	}

	private object ExecuteScalar( string sql )
	{
		using SQLiteConnection connection = OpenConnection();
		using SQLiteCommand command = connection.CreateCommand();

		command.CommandText = sql;

		return command.ExecuteScalar();
	}

	private SQLiteConnection OpenConnection()
	{
		SQLiteConnection connection = new ( ConnectionString );

		connection.Open();

		return connection;
	}
}
