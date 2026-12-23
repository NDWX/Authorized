using System.Data;
using System.Data.Common;
using System.Text.Json;
using Pug.Application.Data;
using Pug.Application.Security;
using Pug.Effable;

namespace Pug.Authorized.Data.PostgreSql.AdoNet;

/// <summary>
/// The PostgreSQL implementation of <see cref="IAuthorizedDataStore"/> that uses ADO.NET only. See that
/// interface for the behaviour every member must have.
/// </summary>
/// <remarks>
/// <para>
/// <b>Why ADO.NET only.</b> Dapper's type handlers are global to the process. A host that also uses another
/// Dapper-based provider, or Dapper for its own data, may have registered handlers that convert
/// <see cref="DateTime"/> or the context types differently; the SQLite provider, for example, reads a
/// <see cref="DateTime"/> by casting the column's value to a number of ticks. This provider does not use
/// Dapper, so no handler a host registers can change how it binds parameters or reads rows.
/// </para>
/// <para>
/// <b>Generic ADO.NET.</b> The members use <see cref="DbCommand"/> and <see cref="DbDataReader"/>, not the
/// Npgsql types, so the store also works with a <see cref="DbProviderFactory"/> that wraps Npgsql. For that
/// reason no parameter sets an Npgsql-specific type: the context is sent as text and cast to <c>jsonb</c> in
/// the SQL statement, and each timestamp is sent as a <see cref="DateTime"/> in UTC, which Npgsql writes to
/// <c>timestamptz</c>.
/// </para>
/// <para>
/// <b>Timestamps</b> are stored as <c>timestamptz</c>, which keeps microseconds: the last digit of a
/// <see cref="DateTime"/>'s 100-nanosecond ticks is lost. A timestamp whose
/// <see cref="DateTime.Kind"/> is <see cref="DateTimeKind.Unspecified"/> is taken to be local time, as
/// <see cref="DateTime.ToUniversalTime"/> does. Timestamps are returned in UTC.
/// </para>
/// <para>
/// <b>Comparisons.</b> Every filter uses <c>=</c>. PostgreSQL compares <c>text</c> with the database's
/// default collation, which is always deterministic, so the comparison is exact and case-sensitive. No query
/// uses <c>like</c>, so no character acts as a wildcard.
/// </para>
/// </remarks>
public class AuthorizationDataSession : ApplicationDataSession, IAuthorizedDataStore
{
	// The same options as the SQLite provider, so the stored JSON has the same shape in every database.
	private static readonly JsonSerializerOptions ContextSerializerOptions = new ()
	{
		WriteIndented = false,
		PropertyNameCaseInsensitive = true
	};

	// The columns of a full entry, as ReadEntry reads them.
	private const string EntryColumns =
		@"identifier, action, context::text as context, permissions,
		registrationTimestamp, registrantType, registrantIdentifier,
		lastUpdateTimestamp, lastUpdaterType, lastUpdaterIdentifier";

	// The filter on an exact scope and purpose; its parameters are added by AddScopeParameters.
	private const string ScopeFilter =
		@"domain = @domain and purpose = @purpose
		and objectType = @objectType and objectIdentifier = @objectIdentifier";

	public AuthorizationDataSession( IDbConnection databaseSession )
		: base( databaseSession )
	{
	}

	// The base class exposes the connection as IDbConnection, which has no asynchronous members. Every
	// ADO.NET provider's connection, Npgsql's included, derives from DbConnection.
	private DbConnection DbConnection => (DbConnection)Connection;

	public async Task<IEnumerable<AccessControlEntry>> GetAccessControlEntriesAsync(
		string purpose, NounQualifier domainObject, Noun subject )
	{
		ArgumentNullException.ThrowIfNull( domainObject );

		await using DbCommand command = DbConnection.CreateCommand();

		command.CommandText =
			$@"select {EntryColumns}
				from authorizations
				where {ScopeFilter}
					and subjectType = @subjectType and subjectIdentifier = @subjectIdentifier";

		AddScopeParameters( command, purpose, domainObject );
		AddParameter( command, "subjectType", subject.Type );
		AddParameter( command, "subjectIdentifier", subject.Identifier );

		await using DbDataReader reader = await command.ExecuteReaderAsync().ConfigureAwait( false );

		List<AccessControlEntry> entries = new ();

		while( await reader.ReadAsync().ConfigureAwait( false ) )
			entries.Add( ReadEntry( reader ) );

		return entries;
	}

	public async Task<IEnumerable<AccessControlEntryDefinition>> GetAccessControlEntryDefinitionsForActionAsync(
		string purpose, NounQualifier scope, Noun subject, string action )
	{
		ArgumentNullException.ThrowIfNull( scope );

		// A blank action must never widen the lookup to every action: this method answers permission
		// checks, so it refuses the request instead.
		if( string.IsNullOrWhiteSpace( action ) )
			throw new ArgumentException( "Value cannot be null or whitespace.", nameof(action) );

		await using DbCommand command = DbConnection.CreateCommand();

		command.CommandText =
			$@"select action, context::text as context, permissions
				from authorizations
				where {ScopeFilter}
					and subjectType = @subjectType and subjectIdentifier = @subjectIdentifier
					and action = @action";

		AddScopeParameters( command, purpose, scope );
		AddParameter( command, "subjectType", subject.Type );
		AddParameter( command, "subjectIdentifier", subject.Identifier );
		AddParameter( command, "action", action );

		await using DbDataReader reader = await command.ExecuteReaderAsync().ConfigureAwait( false );

		List<AccessControlEntryDefinition> definitions = new ();

		while( await reader.ReadAsync().ConfigureAwait( false ) )
			definitions.Add( ReadDefinition( reader ) );

		return definitions;
	}

	public async Task<IDictionary<Noun, IEnumerable<AccessControlEntry>>> GetAccessControlListsAsync(
		string purpose, NounQualifier domainObject )
	{
		ArgumentNullException.ThrowIfNull( domainObject );

		await using DbCommand command = DbConnection.CreateCommand();

		command.CommandText =
			$@"select subjectType, subjectIdentifier, {EntryColumns}
				from authorizations
				where {ScopeFilter}";

		AddScopeParameters( command, purpose, domainObject );

		await using DbDataReader reader = await command.ExecuteReaderAsync().ConfigureAwait( false );

		// Noun is a record, so subjects with the same type and identifier share one key.
		Dictionary<Noun, List<AccessControlEntry>> entriesBySubject = new ();

		while( await reader.ReadAsync().ConfigureAwait( false ) )
		{
			Noun subject = new ()
			{
				Type = reader.GetString( reader.GetOrdinal( "subjectType" ) ),
				Identifier = reader.GetString( reader.GetOrdinal( "subjectIdentifier" ) )
			};

			if( !entriesBySubject.TryGetValue( subject, out List<AccessControlEntry>? entries ) )
			{
				entries = new List<AccessControlEntry>();
				entriesBySubject.Add( subject, entries );
			}

			entries.Add( ReadEntry( reader ) );
		}

		return entriesBySubject.ToDictionary(
				x => x.Key,
				x => (IEnumerable<AccessControlEntry>)x.Value
			);
	}

	public async Task DeleteAccessControlEntriesAsync( string purpose, NounQualifier domainObject, Noun? subject = null )
	{
		ArgumentNullException.ThrowIfNull( domainObject );

		await using DbCommand command = DbConnection.CreateCommand();

		command.CommandText =
			$@"delete from authorizations
				where {ScopeFilter}
					and (@subjectType is null or (subjectType = @subjectType and subjectIdentifier = @subjectIdentifier))";

		AddScopeParameters( command, purpose, domainObject );

		// Without a subject, both parameters are null and every subject's entries at the scope are deleted.
		// The parameters are declared as strings: PostgreSQL cannot infer the type of a bare null that is
		// only compared with 'is null'.
		AddParameter( command, "subjectType", subject?.Type, DbType.String );
		AddParameter( command, "subjectIdentifier", subject?.Identifier, DbType.String );

		await command.ExecuteNonQueryAsync().ConfigureAwait( false );
	}

	// Takes PostgreSQL's transaction-level advisory lock on the scope; see IAuthorizedDataStore.LockObjectAsync.
	// - The key is the text 'pug.authorized.' followed by the scope as a JSON array of domain, type and
	//   identifier. The prefix keeps the key apart from advisory locks the host takes for its own use, and the
	//   JSON array keeps scopes apart whatever characters their parts contain. Purpose is left out, so one
	//   lock covers the scope for every purpose.
	// - pg_advisory_xact_lock takes a 64-bit number, so the key is hashed with hashtextextended (PostgreSQL 11
	//   or later). Two scopes whose keys hash alike only wait for each other needlessly; neither result changes.
	// - The lock is released when the transaction ends. Outside a transaction it would be released as soon as
	//   the statement ends, so it protects only a session enlisted in the unit of work's scope.
	// - The wait is bounded by the command timeout (Npgsql's default is 30 seconds); a command that times out
	//   throws and the unit of work rolls back.
	// The statement must stay identical in the ADO.NET and Dapper providers, so that hosts using both on one
	// database lock each other out.
	internal const string LockObjectStatement =
		@"select pg_advisory_xact_lock(hashtextextended(
			'pug.authorized.' || json_build_array(@domain::text, @objectType::text, @objectIdentifier::text)::text, 0))";

	public async Task LockObjectAsync( NounQualifier domainObject )
	{
		ArgumentNullException.ThrowIfNull( domainObject );

		await using DbCommand command = DbConnection.CreateCommand();

		command.CommandText = LockObjectStatement;

		AddParameter( command, "domain", domainObject.Domain ?? string.Empty );
		AddParameter( command, "objectType", domainObject.Type ?? string.Empty );
		AddParameter( command, "objectIdentifier", domainObject.Identifier ?? string.Empty );

		await command.ExecuteNonQueryAsync().ConfigureAwait( false );
	}

	public async Task<bool> AccessControlEntryExistsAsync( string identifier )
	{
		await using DbCommand command = DbConnection.CreateCommand();

		command.CommandText = "select exists(select 1 from authorizations where identifier = @identifier)";

		AddParameter( command, "identifier", identifier );

		return (bool)( await command.ExecuteScalarAsync().ConfigureAwait( false ) )!;
	}

	public async Task InsertAsync( string purpose, NounQualifier domainObject, Noun subject,
									AccessControlEntry accessControlEntry )
	{
		ArgumentNullException.ThrowIfNull( domainObject );

		await using DbCommand command = DbConnection.CreateCommand();

		// A duplicate identifier, or a duplicate (scope, purpose, subject, action), violates a constraint of the
		// table; Npgsql then throws a PostgresException, which is left to propagate.
		command.CommandText =
			@"insert into authorizations(identifier, domain, purpose, objectType, objectIdentifier,
										subjectType, subjectIdentifier, action, context, permissions,
										registrationTimestamp, registrantType, registrantIdentifier,
										lastUpdateTimestamp, lastUpdaterType, lastUpdaterIdentifier)
				values(@identifier, @domain, @purpose, @objectType, @objectIdentifier,
						@subjectType, @subjectIdentifier, @action, @context::jsonb, @permissions,
						@registrationTimestamp, @registrantType, @registrantIdentifier,
						@lastUpdateTimestamp, @lastUpdaterType, @lastUpdaterIdentifier)";

		AddParameter( command, "identifier", accessControlEntry.Identifier );
		AddScopeParameters( command, purpose, domainObject );
		AddParameter( command, "subjectType", subject.Type );
		AddParameter( command, "subjectIdentifier", subject.Identifier );
		AddParameter( command, "action", accessControlEntry.Definition.Action );
		AddParameter( command, "context",
					JsonSerializer.Serialize( accessControlEntry.Definition.Context, ContextSerializerOptions ) );
		AddParameter( command, "permissions", (int)accessControlEntry.Definition.Permissions );
		AddParameter( command, "registrationTimestamp", accessControlEntry.Registration.Timestamp.ToUniversalTime() );
		AddParameter( command, "registrantType", accessControlEntry.Registration.Actor.Type );
		AddParameter( command, "registrantIdentifier", accessControlEntry.Registration.Actor.Identifier );
		AddParameter( command, "lastUpdateTimestamp", accessControlEntry.LastUpdate?.Timestamp.ToUniversalTime() );
		AddParameter( command, "lastUpdaterType", accessControlEntry.LastUpdate?.Actor.Type ?? string.Empty );
		AddParameter( command, "lastUpdaterIdentifier", accessControlEntry.LastUpdate?.Actor.Identifier ?? string.Empty );

		int rows = await command.ExecuteNonQueryAsync().ConfigureAwait( false );

		if( rows != 1 )
			throw new DataException( "Unable to insert AccessControlEntry record" );
	}

	// Adds the parameters of ScopeFilter. A null scope field is stored and looked up as '', meaning "any".
	private static void AddScopeParameters( DbCommand command, string purpose, NounQualifier scope )
	{
		AddParameter( command, "domain", scope.Domain ?? string.Empty );
		AddParameter( command, "purpose", purpose );
		AddParameter( command, "objectType", scope.Type ?? string.Empty );
		AddParameter( command, "objectIdentifier", scope.Identifier ?? string.Empty );
	}

	// Without a dbType, the provider infers the parameter's type from the value.
	private static void AddParameter( DbCommand command, string name, object? value, DbType? dbType = null )
	{
		DbParameter parameter = command.CreateParameter();

		parameter.ParameterName = name;
		parameter.Value = value ?? DBNull.Value;

		if( dbType.HasValue )
			parameter.DbType = dbType.Value;

		command.Parameters.Add( parameter );
	}

	private static AccessControlEntryDefinition ReadDefinition( DbDataReader reader )
	{
		return new AccessControlEntryDefinition
		{
			Action = reader.GetString( reader.GetOrdinal( "action" ) ),
			Context = JsonSerializer.Deserialize<IEnumerable<AccessControlContextEntry>>(
				reader.GetString( reader.GetOrdinal( "context" ) ), ContextSerializerOptions )!,
			Permissions = (Permissions)reader.GetInt32( reader.GetOrdinal( "permissions" ) )
		};
	}

	// Reads one row selected with EntryColumns. Npgsql reads a timestamptz as a DateTime in UTC.
	private static AccessControlEntry ReadEntry( DbDataReader reader )
	{
		int lastUpdateTimestampOrdinal = reader.GetOrdinal( "lastUpdateTimestamp" );

		return new AccessControlEntry
		{
			Identifier = reader.GetString( reader.GetOrdinal( "identifier" ) ),
			Definition = ReadDefinition( reader ),
			Registration = new ActionContext<Reference>
			{
				Timestamp = reader.GetDateTime( reader.GetOrdinal( "registrationTimestamp" ) ),
				Actor = new Reference
				{
					Type = reader.GetString( reader.GetOrdinal( "registrantType" ) ),
					Identifier = reader.GetString( reader.GetOrdinal( "registrantIdentifier" ) )
				}
			},
			// An entry that was never updated has no last-update timestamp; its updater columns hold ''.
			LastUpdate = reader.IsDBNull( lastUpdateTimestampOrdinal )
							? null!
							: new ActionContext<Reference>
							{
								Timestamp = reader.GetDateTime( lastUpdateTimestampOrdinal ),
								Actor = new Reference
								{
									Type = reader.GetString( reader.GetOrdinal( "lastUpdaterType" ) ),
									Identifier = reader.GetString( reader.GetOrdinal( "lastUpdaterIdentifier" ) )
								}
							}
		};
	}
}
