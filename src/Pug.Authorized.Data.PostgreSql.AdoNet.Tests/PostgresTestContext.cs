using System;
using System.Threading.Tasks;
using Npgsql;
using Pug.Authorized.Data.Tests.Common;
using Testcontainers.PostgreSql;

namespace Pug.Authorized.Data.PostgreSql.AdoNet.Tests;

/// <summary>
/// Gives one test class a PostgreSQL database of its own, holding an empty <c>authorizations</c> table,
/// inside a PostgreSQL container shared by every test class.
/// </summary>
/// <remarks>
/// The tests need Docker. Starting a container takes seconds, so the container is started once, on first use,
/// and Testcontainers' resource reaper removes it when the test process ends. A database is cheap, so each test
/// class gets a fresh one and cannot see another class's entries.
/// </remarks>
public sealed class PostgresTestContext : DataStoreTestContext<AuthorizationDataStore>
{
	private static readonly Lazy<Task<PostgreSqlContainer>> SharedContainer = new ( StartContainerAsync );

	private string _serverConnectionString = string.Empty;
	private string _databaseName = string.Empty;

	private static async Task<PostgreSqlContainer> StartContainerAsync()
	{
		PostgreSqlContainer container = new PostgreSqlBuilder( "postgres:17-alpine" ).Build();

		await container.StartAsync();

		return container;
	}

	protected override async Task<AuthorizationDataStore> CreateDataStoreAsync()
	{
		PostgreSqlContainer container = await SharedContainer.Value;

		_serverConnectionString = container.GetConnectionString();
		_databaseName = $"authorized_{Guid.NewGuid():N}";

		await ExecuteOnServerAsync( $"create database {_databaseName}" );

		string connectionString =
			new NpgsqlConnectionStringBuilder( _serverConnectionString ) { Database = _databaseName }
				.ConnectionString;

		AuthorizationDataStore.CreateSchema( connectionString );

		return new AuthorizationDataStore( connectionString );
	}

	// 'with (force)' ends the pooled connections that still point at the database.
	protected override Task DeleteDataStoreAsync() =>
		ExecuteOnServerAsync( $"drop database if exists {_databaseName} with (force)" );

	/// <summary>
	/// Determines whether any session on the server holds the transaction-level advisory lock whose key is
	/// <paramref name="key"/>, hashed as the provider hashes it.
	/// </summary>
	/// <remarks>
	/// PostgreSQL lists a lock taken with a 64-bit key in <c>pg_locks</c> with the key's high 32 bits in
	/// <c>classid</c>, its low 32 bits in <c>objid</c>, and <c>objsubid</c> set to 1.
	/// </remarks>
	public async Task<bool> AdvisoryLockIsHeldAsync( string key )
	{
		// The check is made from outside the transaction that holds the lock. Without Enlist=false, a connection
		// opened inside that transaction's scope would enlist in it as a second participant, which aborts it.
		await using NpgsqlConnection connection =
			new ( new NpgsqlConnectionStringBuilder( _serverConnectionString ) { Enlist = false }.ConnectionString );
		await using NpgsqlCommand command = new (
			@"select exists(
				select 1 from pg_locks
				where locktype = 'advisory' and objsubid = 1 and granted
					and ((classid::bigint << 32) | objid::bigint) = hashtextextended(@key, 0))",
			connection );

		command.Parameters.AddWithValue( "key", key );

		await connection.OpenAsync();

		return (bool)( await command.ExecuteScalarAsync() )!;
	}

	private async Task ExecuteOnServerAsync( string sql )
	{
		await using NpgsqlConnection connection = new ( _serverConnectionString );
		await using NpgsqlCommand command = new ( sql, connection );

		await connection.OpenAsync();
		await command.ExecuteNonQueryAsync();
	}
}
