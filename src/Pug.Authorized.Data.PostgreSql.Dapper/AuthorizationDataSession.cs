using System.Data;
using Dapper;
using Pug.Application.Data;
using Pug.Application.Security;
using Pug.Effable;

namespace Pug.Authorized.Data.PostgreSql.Dapper;

/// <summary>
/// The PostgreSQL implementation of <see cref="IAuthorizedDataStore"/> that uses Dapper. See that interface
/// for the behaviour every member must have.
/// </summary>
/// <remarks>
/// <para>
/// <b>Dapper's handlers are global.</b> Like the SQLite provider, this session registers its type handler
/// with Dapper when it is constructed, and Dapper keeps type handlers for the whole process. Npgsql converts
/// <c>timestamptz</c> to and from <see cref="DateTime"/> by itself, so this provider registers no
/// <see cref="DateTime"/> handler and relies on none being registered. A host that also loads the SQLite
/// provider, or registers its own <see cref="DateTime"/> handler, breaks this provider's reads of timestamps;
/// such a host should use the <c>Pug.Authorized.Data.PostgreSql.AdoNet</c> provider, which does not use
/// Dapper.
/// </para>
/// <para>
/// <b>Timestamps</b> are stored as <c>timestamptz</c>, which keeps microseconds: the last digit of a
/// <see cref="DateTime"/>'s 100-nanosecond ticks is lost. Npgsql writes only a <see cref="DateTime"/> in UTC
/// to <c>timestamptz</c>, so each timestamp is converted with <see cref="DateTime.ToUniversalTime"/>, which
/// takes a timestamp whose <see cref="DateTime.Kind"/> is <see cref="DateTimeKind.Unspecified"/> to be local
/// time. Timestamps are returned in UTC.
/// </para>
/// <para>
/// <b>Comparisons.</b> Every filter uses <c>=</c>. PostgreSQL compares <c>text</c> with the database's
/// default collation, which is always deterministic, so the comparison is exact and case-sensitive. No query
/// uses <c>like</c>, so no character acts as a wildcard.
/// </para>
/// </remarks>
public class AuthorizationDataSession : ApplicationDataSession, IAuthorizedDataStore
{
	public AuthorizationDataSession( IDbConnection databaseSession )
		: base( databaseSession )
	{
		SqlMapper.AddTypeHandler( AccessControlContextEntriesTypeHandler.Instance );
	}

	public async Task<IEnumerable<AccessControlEntry>> GetAccessControlEntriesAsync( string purpose, NounQualifier domainObject, Noun subject )
	{
		ArgumentNullException.ThrowIfNull( domainObject );

		return await Connection
					.QueryAsync<AccessControlEntryDefinition, AccessControlEntry, DateTime, Reference,
						DateTime?, Reference, AccessControlEntry>(
						@"select action, context::text as context, permissions, identifier,
                           	registrationTimestamp as timestamp, registrantType as type, registrantIdentifier as identifier,
                           	lastUpdateTimestamp as timestamp, lastUpdaterType as type, lastUpdaterIdentifier as identifier
							from authorizations
							where domain = @domain and purpose = @purpose
								and objectType = @objectType
							  	and objectIdentifier = @objectIdentifier
								and subjectType = @subjectType
							  	and subjectIdentifier = @subjectIdentifier",
						param: new
						{
							domain = domainObject.Domain ?? string.Empty,
							purpose,
							objectType = domainObject.Type ?? string.Empty,
							objectIdentifier = domainObject.Identifier ?? string.Empty,
							subjectType = subject.Type,
							subjectIdentifier = subject.Identifier
						},
						splitOn: "identifier, timestamp, type, timestamp, type",
						map: ( definition, entry, registrationTimestamp, registrar, lastUpdateTimestamp,
								lastUpdater ) =>
							entry with
							{
								Definition = definition,
								Registration = new ActionContext<Reference>()
								{
									Actor = registrar,
									Timestamp = registrationTimestamp
								},
								LastUpdate = lastUpdateTimestamp == null
												? null!
												: new ActionContext<Reference>()
												{
													Actor = lastUpdater,
													Timestamp = lastUpdateTimestamp.Value
												}
							}
					).ConfigureAwait( false );
	}

	public async Task<IEnumerable<AccessControlEntryDefinition>> GetAccessControlEntryDefinitionsForActionAsync(
		string purpose, NounQualifier scope, Noun subject, string action )
	{
		ArgumentNullException.ThrowIfNull( scope );

		// A blank action must never widen the lookup to every action: this method answers permission
		// checks, so it refuses the request instead.
		if( string.IsNullOrWhiteSpace( action ) )
			throw new ArgumentException( "Value cannot be null or whitespace.", nameof(action) );

		return await Connection.QueryAsync<AccessControlEntryDefinition>(
					@"select action, context::text as context, permissions
						from authorizations
						where domain = @domain and purpose = @purpose
							and objectType = @objectType
							and objectIdentifier = @objectIdentifier
							and subjectType = @subjectType
							and subjectIdentifier = @subjectIdentifier
							and action = @action",
					new
					{
						domain = scope.Domain ?? string.Empty,
						purpose,
						objectType = scope.Type ?? string.Empty,
						objectIdentifier = scope.Identifier ?? string.Empty,
						subjectType = subject.Type,
						subjectIdentifier = subject.Identifier,
						action
					}
				).ConfigureAwait( false );
	}

	public async Task<IDictionary<Noun, IEnumerable<AccessControlEntry>>> GetAccessControlListsAsync( string purpose, NounQualifier domainObject )
	{
		ArgumentNullException.ThrowIfNull( domainObject );

		IEnumerable<KeyValuePair<Noun, AccessControlEntry>> entries =
			await Connection
				.QueryAsync<Noun, AccessControlEntryDefinition, AccessControlEntry, DateTime, Reference,
					DateTime?, Reference, KeyValuePair<Noun, AccessControlEntry>>(
					@"select subjectType as type, subjectIdentifier as identifier, action, context::text as context, permissions, identifier,
                           	registrationTimestamp as timestamp, registrantType as type, registrantIdentifier as identifier,
                           	lastUpdateTimestamp as timestamp, lastUpdaterType as type, lastUpdaterIdentifier as identifier
							from authorizations
							where domain = @domain and purpose = @purpose and objectType = @objectType and objectIdentifier = @objectIdentifier",
					param: new
					{
						domain = domainObject.Domain ?? string.Empty,
						purpose,
						objectType = domainObject.Type ?? string.Empty,
						objectIdentifier = domainObject.Identifier ?? string.Empty
					},
					splitOn: "action, identifier, timestamp, type, timestamp, type",
					map: ( subject, definition, entry, registrationTimestamp, registrar, lastUpdateTimestamp, lastUpdater ) =>
						new KeyValuePair<Noun, AccessControlEntry>(
							subject,
							entry with
							{
								Definition = definition,
								Registration = new ActionContext<Reference>()
									{ Actor = registrar, Timestamp = registrationTimestamp },
								LastUpdate = lastUpdateTimestamp == null
												? null!
												: new ActionContext<Reference>()
													{ Actor = lastUpdater, Timestamp = lastUpdateTimestamp.Value }
							}
						)
				).ConfigureAwait( false );

		return entries
				.GroupBy( x => x.Key,
						( subject, entries ) =>
							new KeyValuePair<Noun, IEnumerable<AccessControlEntry>>(
								subject,
								entries.Select( x => x.Value )
							)
				)
				.ToDictionary( x => x.Key, x => x.Value );
	}

	public async Task DeleteAccessControlEntriesAsync( string purpose, NounQualifier domainObject, Noun? subject = null )
	{
		ArgumentNullException.ThrowIfNull( domainObject );

		await Connection.ExecuteAsync(
			@"delete from authorizations
       					where purpose = @purpose and domain = @domain and
       					      objectType = @objectType and objectIdentifier = @objectIdentifier and
       					      (@subjectType is null or (subjectType = @subjectType and subjectIdentifier = @subjectIdentifier))",
			new
			{
				domain = domainObject.Domain ?? string.Empty,
				purpose,
				objectType = domainObject.Type ?? string.Empty,
				objectIdentifier = domainObject.Identifier ?? string.Empty,
				subjectType = subject?.Type,
				subjectIdentifier = subject?.Identifier
			}
		).ConfigureAwait( false );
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

		await Connection.ExecuteAsync(
			LockObjectStatement,
			new
			{
				domain = domainObject.Domain ?? string.Empty,
				objectType = domainObject.Type ?? string.Empty,
				objectIdentifier = domainObject.Identifier ?? string.Empty
			}
		).ConfigureAwait( false );
	}

	public async Task<bool> AccessControlEntryExistsAsync( string identifier )
	{
		int rows = await Connection.ExecuteScalarAsync<int>(
						"select count(action) from authorizations where identifier = @identifier",
						new { identifier }
					).ConfigureAwait( false );

		return rows > 0;
	}

	public async Task InsertAsync( string purpose, NounQualifier domainObject, Noun subject, AccessControlEntry accessControlEntry )
	{
		ArgumentNullException.ThrowIfNull( domainObject );

		// The context parameter is JSON text, written by AccessControlContextEntriesTypeHandler; PostgreSQL does
		// not convert text to jsonb by itself, so the statement casts it.
		int rows = await Connection.ExecuteAsync(
						@"insert into authorizations(identifier, domain, purpose, objectType, objectIdentifier,
												subjectType, subjectIdentifier, action, context, permissions,
                           						registrationTimestamp, registrantType, registrantIdentifier,
                           						lastUpdateTimestamp, lastUpdaterType, lastUpdaterIdentifier)
                           				values(@identifier, @domain, @purpose, @objectType, @objectIdentifier,
												@subjectType, @subjectIdentifier, @action, @context::jsonb, @permissions,
                           						@registrationTimestamp, @registrantType, @registrantIdentifier,
                           				       @lastUpdateTimestamp, @lastUpdaterType, @lastUpdaterIdentifier)",
						new
						{
							identifier = accessControlEntry.Identifier,
							domain = domainObject.Domain ?? string.Empty,
							purpose,
							objectType = domainObject.Type ?? string.Empty,
							objectIdentifier = domainObject.Identifier ?? string.Empty,
							subjectType = subject.Type,
							subjectIdentifier = subject.Identifier,
							action = accessControlEntry.Definition.Action,
							context = accessControlEntry.Definition.Context,
							permissions = accessControlEntry.Definition.Permissions,
							registrationTimestamp = accessControlEntry.Registration.Timestamp.ToUniversalTime(),
							registrantType = accessControlEntry.Registration.Actor.Type,
							registrantIdentifier = accessControlEntry.Registration.Actor.Identifier,
							lastUpdateTimestamp = accessControlEntry.LastUpdate?.Timestamp.ToUniversalTime(),
							lastUpdaterType = accessControlEntry.LastUpdate?.Actor.Type ?? string.Empty,
							lastUpdaterIdentifier = accessControlEntry.LastUpdate?.Actor.Identifier ?? string.Empty
						},
						commandType: CommandType.Text
					).ConfigureAwait( false );

		if( rows < 0 )
			throw new DataException( "Unable to insert AccessControlEntry record" );
	}
}
