using System.Data;
using System.Data.Common;
using Npgsql;
using Pug.Application.Data;

namespace Pug.Authorized.Data.PostgreSql.AdoNet;

/// <summary>
/// Stores access control entries in a PostgreSQL database, in a table named <c>authorizations</c>, using
/// ADO.NET only.
/// </summary>
/// <remarks>
/// <para>
/// The table is created in the first schema of the connection's search path, unless the schema is chosen
/// with the <c>Search Path</c> setting of the connection string. Create it with <see cref="CreateSchema"/>,
/// or run the scripts that <see cref="ApplicationData{T}.GetSchemaUpgradeScripts()"/> returns with your own
/// migration tooling.
/// </para>
/// <para>
/// The table is the same as the one the <c>Pug.Authorized.Data.PostgreSql.Dapper</c> provider uses, so a
/// host can switch between the two providers without migrating its data.
/// </para>
/// <para>
/// The business logic replaces a subject's entries by deleting and re-inserting them inside an ambient
/// <see cref="System.Transactions.TransactionScope"/>. Npgsql connections enlist in that transaction when
/// they open, unless the connection string sets <c>Enlist=false</c>; do not set it, or the replacement is
/// no longer atomic.
/// </para>
/// </remarks>
public class AuthorizationDataStore : ApplicationData<AuthorizationDataSession>
{
	/// <summary>
	/// The script that creates the <c>authorizations</c> table. It does nothing if the table already exists,
	/// whatever that table's columns are.
	/// </summary>
	/// <remarks>
	/// <para>
	/// The column names are written in camelCase, as in the SQLite provider, and are not quoted. PostgreSQL
	/// therefore stores them in lower case (for example <c>objecttype</c>), and every statement can refer to
	/// them in any letter case without quoting.
	/// </para>
	/// <para>
	/// The unique constraint's index begins with every column the lookups filter on, in the order
	/// (domain, purpose, objectType, objectIdentifier, subjectType, subjectIdentifier, action). Every query in
	/// <see cref="AuthorizationDataSession"/> compares a leading run of those columns for equality, so that one
	/// index serves all of them and no other index is needed.
	/// </para>
	/// <para>
	/// This script must stay identical to the one in the <c>Pug.Authorized.Data.PostgreSql.Dapper</c> provider.
	/// </para>
	/// </remarks>
	internal const string CreateTableScript =
		@"create table if not exists authorizations(
			identifier text not null,
			domain text not null,
			purpose text not null,
			objectType text not null,
			objectIdentifier text not null,
			subjectType text not null,
			subjectIdentifier text not null,
			action text not null,
			context jsonb not null,
			permissions integer not null,
			registrationTimestamp timestamptz not null,
			registrantType text not null,
			registrantIdentifier text not null,
			lastUpdateTimestamp timestamptz,
			lastUpdaterType text not null default '',
			lastUpdaterIdentifier text not null default '',
			constraint authorization_pk primary key (identifier),
			constraint authorization_object_subject_action_uq
				unique (domain, purpose, objectType, objectIdentifier, subjectType, subjectIdentifier, action)
		);";

	private const string DropTableScript = "drop table if exists authorizations;";

	/// <summary>
	/// Creates a store that opens its connections with Npgsql.
	/// </summary>
	/// <param name="connectionString">An Npgsql connection string.</param>
	public AuthorizationDataStore( string connectionString )
		: this( connectionString, NpgsqlFactory.Instance )
	{
	}

	/// <summary>
	/// Creates a store that opens its connections with <paramref name="dataProvider"/>.
	/// </summary>
	/// <param name="connectionString">An Npgsql connection string.</param>
	/// <param name="dataProvider">
	/// A factory that creates Npgsql connections, or a wrapper around one, for example to profile queries.
	/// </param>
	public AuthorizationDataStore( string connectionString, DbProviderFactory dataProvider )
		: base( connectionString, dataProvider )
	{
	}

	protected override AuthorizationDataSession CreateApplicationDataSession( IDbConnection databaseSession,
																			DbProviderFactory dataAccessProvider )
	{
		return new AuthorizationDataSession( databaseSession );
	}

	protected override IEnumerable<SchemaVersion> InitializeUpgradeScripts()
	{
		return new[]
		{
			new SchemaVersion(
				1,
				new[]
				{
					new UpgradeScript(
						"create-authorizations",
						"Creates the authorizations table.",
						CreateTableScript,
						DropTableScript
					)
				}
			)
		};
	}

	/// <summary>
	/// Creates the <c>authorizations</c> table in the database that <paramref name="connectionString"/>
	/// connects to, if the table does not exist yet. The database itself must already exist.
	/// </summary>
	/// <param name="connectionString">An Npgsql connection string.</param>
	public static void CreateSchema( string connectionString )
	{
		using NpgsqlConnection connection = new ( connectionString );
		using NpgsqlCommand command = new ( CreateTableScript, connection );

		connection.Open();
		command.ExecuteNonQuery();
	}
}
