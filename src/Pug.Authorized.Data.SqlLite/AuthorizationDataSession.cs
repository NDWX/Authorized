using System.Data;
using System.Transactions;
using Dapper;
using Pug.Application.Data;
using Pug.Application.Security;
using Pug.Authorized;
using Pug.Authorized.Data;
using Pug.Effable;
using Noun = Pug.Authorized.Noun;

namespace Pug.Authorize.Data.SqlLite;

public class AuthorizationDataSession : ApplicationDataSession, IAuthorizedDataStore
{
	public AuthorizationDataSession( IDbConnection databaseSession )
		: base( databaseSession )
	{
		SqlMapper.AddTypeHandler( DateTimeTypeHandler.Instance );
		SqlMapper.AddTypeHandler( NullableDateTimeTypeHandler.Instance );
		SqlMapper.AddTypeHandler( AccessControlContextEntryTypeHandler.Instance );
		SqlMapper.AddTypeHandler( AccessControlContextEntriesTypeHandler.Instance );
	}
	public async Task<IEnumerable<AccessControlEntry>> GetAccessControlEntriesAsync( string purpose, NounQualifier domainObject, Noun subject )
	{
		ArgumentNullException.ThrowIfNull( domainObject );

		return await Connection
					.QueryAsync<AccessControlEntryDefinition, AccessControlEntry, long, Reference,
						long?, Reference, AccessControlEntry>(
						@"select action, context, permissions, identifier,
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
						{

							return entry with
							{
								Definition = definition,
								Registration = new ActionContext<Reference>()
								{
									Actor = registrar,
									Timestamp = DateTime.FromBinary( registrationTimestamp )
								},
								LastUpdate = lastUpdateTimestamp == null
												? null
												: new ActionContext<Reference>()
												{
													Actor = lastUpdater,
													Timestamp =
														DateTime.FromBinary( lastUpdateTimestamp.Value )
												}
							};
						} );
	}

	public async Task<IEnumerable<AccessControlEntryDefinition>> GetAccessControlEntryDefinitionsForActionAsync(
		string purpose, NounQualifier scope, Noun subject, string action )
	{
		ArgumentNullException.ThrowIfNull( scope );

		// A blank action must never widen the lookup to every action: this method answers permission
		// checks, so it refuses the request instead.
		if( string.IsNullOrWhiteSpace( action ) )
			throw new ArgumentException( "Value cannot be null or whitespace.", nameof(action) );

		// The action is compared with '=' rather than 'like'. In SQLite, 'like' treats '%' and '_' as
		// wildcards and ignores the case of ASCII letters, so it would let one action's entries answer a
		// check for another. '=' uses the column's default binary collation, which is case-sensitive and
		// matches the unique constraint on (…, action).
		return await Connection.QueryAsync<AccessControlEntryDefinition>(
					@"select action, context, permissions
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
				);
	}

	public async Task<IDictionary<Noun, IEnumerable<AccessControlEntry>>> GetAccessControlListsAsync( string purpose, NounQualifier domainObject )
	{
		ArgumentNullException.ThrowIfNull( domainObject );

		IEnumerable<KeyValuePair<Noun, AccessControlEntry>> entries =
			await Connection
				.QueryAsync<Noun, AccessControlEntryDefinition, AccessControlEntry, DateTime?, Reference,
					DateTime?, Reference, KeyValuePair<Noun, AccessControlEntry>>(
					@"select subjectType as type, subjectIdentifier as identifier, action, context, permissions, identifier,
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
					splitOn: "identifier, action, identifier, timestamp, type, timestamp, type",
					map: ( subject, definition, entry, registrationTimestamp, registrar, lastUpdateTimestamp, lastUpdater ) =>
						new KeyValuePair<Noun, AccessControlEntry>(
							subject,
							entry with
							{
								Definition = definition,
								Registration = new ActionContext<Reference>()
									{ Actor = registrar, Timestamp = registrationTimestamp!.Value },
								LastUpdate = lastUpdateTimestamp == null
												? null
												: new ActionContext<Reference>()
													{ Actor = lastUpdater, Timestamp = lastUpdateTimestamp.Value }
							}
						)
				);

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
		);
	}

	// Nothing to lock: a write's transaction begins IMMEDIATE (see EnlistInAmbientTransaction), which takes the
	// database's single write lock before the write reads anything, so writes already run one after the other.
	public Task LockObjectAsync( NounQualifier domainObject )
	{
		ArgumentNullException.ThrowIfNull( domainObject );

		return Task.CompletedTask;
	}

	public async Task<bool> AccessControlEntryExistsAsync( string identifier )
	{
		int rows = await Connection.ExecuteScalarAsync<int>(
						"select count(action) from authorizations where identifier = @identifier",
						new { identifier }
					);

		return rows > 0;
	}

	public async Task InsertAsync( string purpose, NounQualifier domainObject, Noun subject, AccessControlEntry accessControlEntry )
	{
		ArgumentNullException.ThrowIfNull( domainObject );

		int rows = await Connection.ExecuteAsync(
						@"insert into authorizations(identifier, domain, purpose, objectType, objectIdentifier, 
												subjectType, subjectIdentifier, action, context, permissions, 
                           						registrationTimestamp, registrantType, registrantIdentifier,
                           						lastUpdateTimestamp, lastUpdaterType, lastUpdaterIdentifier)
                           				values(@identifier, @domain, @purpose, @objectType, @objectIdentifier, 
												@subjectType, @subjectIdentifier, @action, @context, @permissions, 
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
							registrationTimestamp = accessControlEntry.Registration.Timestamp.ToBinary(),
							registrantType = accessControlEntry.Registration.Actor.Type,
							registrantIdentifier = accessControlEntry.Registration.Actor.Identifier,
							// Converted here, like registrationTimestamp, because Dapper does not pass a DateTime or
							// DateTime? parameter through the registered type handlers: System.Data.SQLite would
							// store it as ISO-8601 text, which the queries above cannot read with FromBinary.
							lastUpdateTimestamp = accessControlEntry.LastUpdate?.Timestamp.ToBinary(),
							lastUpdaterType = accessControlEntry.LastUpdate?.Actor.Type ?? string.Empty,
							lastUpdaterIdentifier = accessControlEntry.LastUpdate?.Actor.Identifier ?? string.Empty
						},
						commandType: CommandType.Text
					);

		if( rows < 0 )
			throw new DataException( "Unable to insert AccessControlEntry record" );
	}

	// == Ambient transaction enlistment ==
	// Ported from Pug.Schedula's SQLite session (Pug.Schedula.Data.SQLite.DapperDataSession).

	// AuthorizationDataStore turns off System.Data.SQLite's own enlistment, which would begin a deferred
	// transaction at Read Committed, the level the business logic writes at, and refuses Repeatable Read, the
	// level it reads at. So a session created inside a unit of work's scope opens a SQLite transaction itself
	// and ties its commit or rollback to the scope's outcome. Which kind depends on the unit of work:
	// - A write (Read Committed, or any level not listed below) begins IMMEDIATE: it takes the database write
	//   lock at BEGIN, so concurrent writers queue up front instead of failing to upgrade a read lock to a write
	//   lock ("database is locked"), and what a write reads cannot be changed by another writer before it acts.
	// - A read (Repeatable Read or Snapshot) begins DEFERRED: it takes no lock until its first query, then reads
	//   one consistent state of the database without blocking other readers.
	// System.Data.SQLite begins IMMEDIATE at Serializable and DEFERRED at Read Committed, so both go through
	// ApplicationDataSession's own transaction chain.
	private ScopeEnlistment? _enlistment;

	internal void EnlistInAmbientTransaction( Transaction transaction )
	{
		BeginTransaction( IsRead( transaction.IsolationLevel )
							? System.Data.IsolationLevel.ReadCommitted
							: System.Data.IsolationLevel.Serializable );

		_enlistment = new ScopeEnlistment( this );
		transaction.EnlistVolatile( _enlistment, EnlistmentOptions.None );
	}

	private static bool IsRead( System.Transactions.IsolationLevel level ) =>
		level is System.Transactions.IsolationLevel.RepeatableRead or System.Transactions.IsolationLevel.Snapshot;

	// Pug.Application.Data's ExecuteAsync disposes the session before the scope completes. While the enlisted
	// transaction is still pending, closing the connection is left to the enlistment, which disposes the
	// session once the transaction has been committed or rolled back.
	public override void Dispose()
	{
		if( _enlistment is not null && !_enlistment.Completed )
		{
			_enlistment.DisposeRequested = true;

			return;
		}

		base.Dispose();
	}

	private sealed class ScopeEnlistment : IEnlistmentNotification
	{
		private readonly AuthorizationDataSession _session;

		private bool _committed;

		public ScopeEnlistment( AuthorizationDataSession session )
		{
			_session = session;
		}

		public bool Completed { get; private set; }

		public bool DisposeRequested { get; set; }

		// The SQLite transaction is committed here, in phase one, not in Commit: a commit that fails (for
		// example with SQLITE_BUSY) must abort the scope so that its Dispose throws, rather than surface after
		// the scope has already reported success. A commit in phase one cannot be undone if another participant
		// of the same scope then fails; the business logic's units of work (RequiresNew) enlist nothing else.
		public void Prepare( PreparingEnlistment preparingEnlistment )
		{
			try
			{
				_session.CommitTransaction();
			}
			catch( Exception exception )
			{
				try
				{
					_session.RollbackTransaction();
				}
				catch
				{
					// The commit failure is the error worth reporting.
				}

				Release();
				preparingEnlistment.ForceRollback( exception );

				return;
			}

			_committed = true;
			preparingEnlistment.Prepared();
		}

		public void Commit( Enlistment enlistment ) => Finish( enlistment );

		public void Rollback( Enlistment enlistment ) => Abandon( enlistment );

		public void InDoubt( Enlistment enlistment ) => Abandon( enlistment );

		private void Abandon( Enlistment enlistment )
		{
			try
			{
				if( !_committed )
					_session.RollbackTransaction();
			}
			finally
			{
				Finish( enlistment );
			}
		}

		private void Finish( Enlistment enlistment )
		{
			try
			{
				Release();
			}
			finally
			{
				enlistment.Done();
			}
		}

		// Marks the enlistment complete, and disposes the session if its Dispose was deferred.
		private void Release()
		{
			if( Completed )
				return;

			Completed = true;

			if( DisposeRequested )
				_session.Dispose();
		}
	}
}
