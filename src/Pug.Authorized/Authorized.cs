using Pug.Authorized.Data;
using Pug.Application.Data;
using Pug.Application.Security;
using Pug.Effable;
using Pug.Lang;
using System.Transactions;

namespace Pug.Authorized;

public class Authorized : IAuthorized
{
	// Every call to the data store is a unit of work of its own, run in a TransactionScope by Pug.Application.Data's
	// ExecuteAsync or PerformAsync, as Pug.Schedula's UnitsOfWork does:
	// - Each runs in a new transaction (RequiresNew), never in one the caller already has open. Joining it
	//   (Required) would throw whenever the caller's isolation level differs from the one requested here, as it
	//   does for a TransactionScope created with default options, which is Serializable. The cost is that a
	//   caller's own rollback does not undo changes made through these calls: each commits on its own.
	// - Reads run at Repeatable Read, so every query of one read, such as a permission check widening through
	//   scopes, sees the same snapshot. A read-only transaction never fails at that level.
	// - Writes run at Read Committed. Under Serializable, PostgreSQL would fail one of two concurrent replacements
	//   of the same entries with a serialization error (SQLSTATE 40001), which the caller would have to retry.
	//   Read Committed alone does not keep the two apart either: neither sees the rows the other inserts, so the
	//   later one would fail on the unique constraint on (scope, subject, action), or, when they replace
	//   different actions, leave both sets of entries. Every write therefore first takes the data store's lock on
	//   the object it changes (IAuthorizedDataStore.LockObjectAsync), so writes to one object run one after the
	//   other and each reads what the previous one committed.
	// - The permission check before a write runs as a read of its own, outside the write and without the lock,
	//   so that permission checks never queue behind writes. It can therefore use entries that a write to the
	//   same object replaces between the check and this write; that brief window is accepted.
	// A SQLite store enlists itself and chooses its own locking from the level: a read begins DEFERRED and a write
	// IMMEDIATE (see the SQLite provider's AuthorizationDataSession).
	// The timeout is the one a TransactionScope gets when no options are given; a zero timeout would mean the
	// maximum instead.
	private const TransactionScopeOption UnitOfWorkScope = TransactionScopeOption.RequiresNew;

	private static readonly TransactionOptions ReadOptions = new ()
	{
		IsolationLevel = IsolationLevel.RepeatableRead,
		Timeout = TransactionManager.DefaultTimeout
	};

	private static readonly TransactionOptions WriteOptions = new ()
	{
		IsolationLevel = IsolationLevel.ReadCommitted,
		Timeout = TransactionManager.DefaultTimeout
	};

	private readonly IApplicationData<IAuthorizedDataStore> _dataStoreProvider;
	private readonly Options _options;
	private readonly IdentifierGenerator _identifierGenerator;
	private readonly IPrincipalIdentityAccessor _sessionUserIdentityAccessor;
	private readonly IPrincipalRoleProvider _principalRoleProvider;

	public Authorized( Options options, IdentifierGenerator identifierGenerator,
						IPrincipalIdentityAccessor sessionUserIdentityAccessor,
						IPrincipalRoleProvider principalRoleProvider,
						IApplicationData<IAuthorizedDataStore> dataStoreProvider )
	{
		_dataStoreProvider = dataStoreProvider ?? throw new ArgumentNullException( nameof(dataStoreProvider) );
		_options = options ?? throw new ArgumentNullException( nameof(options) );

		// The management domain must name a domain: an entry stored with an empty domain applies to every
		// domain (see GetEffectivePermissionAsync), so an empty management domain would be every domain.
		if( string.IsNullOrWhiteSpace( _options.ManagementDomain ) )
			throw new ArgumentException( ExceptionMessages.MANAGEMENT_DOMAIN_MUST_BE_SPECIFIED, nameof(options) );

		_identifierGenerator = identifierGenerator;
		_sessionUserIdentityAccessor = sessionUserIdentityAccessor ??
										throw new ArgumentNullException( nameof(sessionUserIdentityAccessor) );
		_principalRoleProvider = principalRoleProvider ?? throw new ArgumentNullException( nameof(principalRoleProvider) );
	}

	public Authorized( Options options, IdentifierGenerator identifierGenerator,
						ISessionUserIdentityAccessor sessionUserIdentityAccessor,
						IUserRoleProvider userRoleProvider,
						IApplicationData<IAuthorizedDataStore> dataStoreProvider )
	: this( options, identifierGenerator, sessionUserIdentityAccessor, new UserRoleProviderAdapter( userRoleProvider ), dataStoreProvider)
	{
	}

	// Runs a read that returns a result as a unit of work; see ReadOptions.
	private Task<TResult> ReadAsync<TContext, TResult>( Func<IAuthorizedDataStore, TContext, Task<TResult>> read,
														TContext context ) =>
		_dataStoreProvider.ExecuteAsync( read, context, UnitOfWorkScope, ReadOptions );

	// Runs a read that returns nothing, such as a permission check that throws when denied, as a unit of work.
	private Task ReadAsync<TContext>( Func<IAuthorizedDataStore, TContext, Task> read, TContext context ) =>
		_dataStoreProvider.PerformAsync( read, context, UnitOfWorkScope, ReadOptions );

	// Runs a write as a unit of work; see WriteOptions.
	private Task WriteAsync<TContext>( Func<IAuthorizedDataStore, TContext, Task> write, TContext context ) =>
		_dataStoreProvider.PerformAsync( write, context, UnitOfWorkScope, WriteOptions );

	private bool UserIsAdministrator()
	{
		IPrincipalIdentity principalIdentity = _sessionUserIdentityAccessor.GetPrincipalIdentity();

		return principalIdentity.Identifier == _options.AdministrativeUser ||
				_principalRoleProvider.PrincipalIsInRole( principalIdentity.Identifier,
												_options.AdministratorRole );
	}

	private Noun GetCurrentSubject()
	{
		Noun authorizationSubject = new ()
		{
			Identifier = _sessionUserIdentityAccessor.GetPrincipalIdentity().Identifier, Type = SubjectTypes.User
		};

		return authorizationSubject;
	}

	/// <summary>
	/// Get lowest permission level granted to specified <paramref name="subject"/> for <paramref name="action"/> on specified <paramref name="object"/>
	/// </summary>
	/// <param name="subject"></param>
	/// <param name="action"></param>
	/// <param name="purpose"></param>
	/// <param name="object"></param>
	/// <param name="context"></param>
	/// <param name="dataStore"></param>
	/// <returns>Lowest permission level granted to specified <paramref name="subject"/> for <paramref name="action"/> on specified <paramref name="object"/></returns>
	private static async Task<Permissions> GetPermissionAsync( Noun subject, string action, string purpose,
																NounQualifier @object,
																IDictionary<string, IEnumerable<string>> context,
																IAuthorizedDataStore dataStore )
	{
		// get the definitions of the entries for exactly this action at exactly this scope
		IEnumerable<AccessControlEntryDefinition> accessControlEntryDefinitions =
			await dataStore.GetAccessControlEntryDefinitionsForActionAsync( purpose, @object, subject, action )
							.ConfigureAwait( false );

		if( !( accessControlEntryDefinitions?.Any() ?? false ) )
			return Permissions.None;

		Permissions permissions = Permissions.None;

		foreach( AccessControlEntryDefinition accessControlEntryDefinition in accessControlEntryDefinitions )
		{
			bool contextMatched =
				accessControlEntryDefinition.Context.All(
					contextEntry => context.ContainsKey( contextEntry.Key ) &&
									contextEntry.Evaluate( context[contextEntry.Key] )
				);

			if( !contextMatched )
				continue;

			if( accessControlEntryDefinition.Permissions == Permissions.Denied )
				return Permissions.Denied;

			if( permissions < accessControlEntryDefinition.Permissions )
				permissions = accessControlEntryDefinition.Permissions;
		}

		return permissions;
	}

	/// <summary>
	/// Gets the permission <paramref name="subject"/> itself has for <paramref name="action"/> on
	/// <paramref name="object"/>, without its roles.
	/// </summary>
	/// <remarks>
	/// Looks through these scopes in order, and the first one that has a permission for the action decides,
	/// whether it allows or denies:
	/// <list type="number">
	///		<item><description>the object itself: (domain, type, identifier);</description></item>
	///		<item><description>every object of the type in the domain: (domain, type, empty), if the object has an identifier;</description></item>
	///		<item><description>every object in the domain: (domain, empty, empty), if the object has a type;</description></item>
	///		<item><description>every object of the type in every domain: (empty, type, empty), if the object has a domain and a type;</description></item>
	///		<item><description>every object in every domain: (empty, empty, empty), if the object has a domain.</description></item>
	/// </list>
	/// So an entry in the object's own domain always overrides an entry for every domain. Within one scope a
	/// denial overrides a grant (see <see cref="GetPermissionAsync"/>).
	/// </remarks>
	/// <returns>The permission found, or <see cref="Permissions.None"/> if no scope has one.</returns>
	private static async Task<Permissions> GetEffectivePermissionAsync(Noun subject, string action,
		NounQualifier @object,
		IDictionary<string, IEnumerable<string>> context,
		string purpose,
		IAuthorizedDataStore dataSession)
	{
		// check authorization for specified parameters
		Permissions permissions =
			await GetPermissionAsync(subject, action, purpose, @object, context, dataSession)
				.ConfigureAwait(false);

		if (permissions != Permissions.None)
			return permissions;

		if (!string.IsNullOrWhiteSpace(@object.Identifier))
		{
			// check permission for 'action' against entire object 'type' rather than specific object
			// check authorization for object type
			permissions =
				await GetPermissionAsync(
						subject,
						action,
						purpose,
						@object with
						{
							Identifier = string.Empty
						},
						context,
						dataSession
					)
					.ConfigureAwait(false);

			if (permissions != Permissions.None)
				return permissions;
		}

		if (!string.IsNullOrWhiteSpace(@object.Type))
		{
			// check authorization for action
			permissions =
				await GetPermissionAsync(
						subject,
						action,
						purpose,
						@object with { Type = string.Empty, Identifier = string.Empty },
						context,
						dataSession
					)
					.ConfigureAwait(false);

			if (permissions != Permissions.None)
				return permissions;
		}

		if (!string.IsNullOrWhiteSpace(@object.Domain) && !string.IsNullOrWhiteSpace(@object.Type))
		{
			// check authorization for every object of the type, in every domain: such entries are stored
			// with an empty domain and identifier. There is no step for one object in every domain: an
			// object belongs to one domain, so a scope with an identifier but no domain is rejected.
			permissions =
				await GetPermissionAsync(
						subject,
						action,
						purpose,
						new NounQualifier { Domain = string.Empty, Type = @object.Type, Identifier = string.Empty },
						context,
						dataSession
					)
					.ConfigureAwait(false);

			if (permissions != Permissions.None)
				return permissions;
		}

		if (!string.IsNullOrWhiteSpace(@object.Domain))
		{
			// check authorization for action in all domains: entries for every domain are stored with
			// empty domain, type and identifier
			permissions =
				await GetPermissionAsync(
						subject,
						action,
						purpose,
						new NounQualifier { Domain = string.Empty, Type = string.Empty, Identifier = string.Empty },
						context,
						dataSession
					)
					.ConfigureAwait(false);
		}

		return permissions;
	}

	/// <summary>
	/// Determine accumulated effective <paramref name="action"/> permission for <paramref name="action"/> on <paramref name="object"/> granted to <paramref name="roles"/>
	/// </summary>
	/// <param name="roles"></param>
	/// <param name="action"></param>
	/// <param name="object"></param>
	/// <param name="context"></param>
	/// <param name="purpose"></param>
	/// <param name="dataStore"></param>
	/// <returns>
	/// Accumulated effective <paramref name="action"/> permission for <paramref name="action"/> on <paramref name="object"/> granted to <paramref name="roles"/>
	/// </returns>
	private async Task<Permissions> GetEffectivePermissionAsync( IEnumerable<string> roles, string action,
																NounQualifier @object,
																IDictionary<string, IEnumerable<string>> context,
																string purpose, IAuthorizedDataStore dataStore )
	{
		Permissions permissions = Permissions.None;

		Permissions effectivePermissions = permissions;

		// check authorization for each role
		foreach( string role in roles )
		{
			permissions = await GetEffectivePermissionAsync(
							new Noun() { Identifier = role, Type = SubjectTypes.Group },
								action,
								@object,
								context,
								purpose,
								dataStore
							).ConfigureAwait( false );

			if( permissions == Permissions.Denied )
				return Permissions.Denied;

			effectivePermissions |= permissions;
		}

		return effectivePermissions;
	}

	/// <summary>
	/// Determine effective <paramref name="action"/> permission for <paramref name="action"/> on <paramref name="object"/> granted to either <paramref name="subject" /> or it's effective <paramref name="effectiveRoles"/>
	/// </summary>
	/// <param name="subject"></param>
	/// <param name="effectiveRoles"></param>
	/// <param name="action"></param>
	/// <param name="object"></param>
	/// <param name="context"></param>
	/// <param name="purpose"></param>
	/// <param name="dataSession"></param>
	/// <returns>
	/// Accumulated effective <paramref name="action"/> permission for <paramref name="action"/> on <paramref name="object"/> granted to <paramref name="effectiveRoles"/>
	/// </returns>
	private async Task<Permissions> GetEffectivePermissionAsync( Noun subject, IEnumerable<string> effectiveRoles,
																string action,
																NounQualifier @object,
																IDictionary<string, IEnumerable<string>> context,
																string purpose, IAuthorizedDataStore dataSession )
	{
		// check authorization for user
		Permissions permissions =
			await GetEffectivePermissionAsync( subject, action, @object, context, purpose, dataSession )
				.ConfigureAwait( false );

		if( permissions == Permissions.Denied )
			return Permissions.Denied;

		if (subject.Type == SubjectTypes.Group && !effectiveRoles.Any() )
			return permissions;

		Permissions effectivePermissions = permissions;

		// Evaluate effective roles authorization
		effectivePermissions |=
            await GetEffectivePermissionAsync(effectiveRoles, action, @object, context, purpose, dataSession)
				.ConfigureAwait( false );

		if( effectivePermissions == Permissions.Denied || subject.Type == SubjectTypes.Group ||
			@object.Domain == _options.ManagementDomain )
			return effectivePermissions;

        IEnumerable<string> roles =
			await _principalRoleProvider.GetPrincipalRolesAsync( subject.Identifier ).ConfigureAwait( false );

		if( !roles.Any() )
			return effectivePermissions;

		effectivePermissions |=
			await GetEffectivePermissionAsync( roles, action, @object, context, purpose, dataSession )
				.ConfigureAwait( false );

		return effectivePermissions;
	}

	private Task CheckSetAceAuthorizationAsync( string purpose, NounQualifier @object,
												Dictionary<string, IEnumerable<string>> authorizationContext,
												Noun authorizationSubject )
	{
		return ReadAsync(
			async ( dataSession, ctx ) =>
			{
				bool allowed = false;

				Permissions effectivePermissions =
					await ctx.@this.GetEffectivePermissionAsync(
								ctx.authorizationSubject,
								await ctx.@this._principalRoleProvider
										.GetPrincipalRolesAsync( ctx.authorizationSubject.Identifier )
										.ConfigureAwait( false ),
								AdministrativeActions.ManagePermissions,
								ctx.@object,
								ctx.authorizationContext,
								ctx.purpose,
								dataSession
							)
							.ConfigureAwait( false );

				allowed =
					( // users with permissions are allowed to manage permissions
						effectivePermissions == Permissions.Allowed
					) ||
					( ctx.@this.UserIsAdministrator() && effectivePermissions != Permissions.Denied );


				if( !allowed )
					throw new NotAuthorized();
			},
			new
			{
				@this = this,
				@object = @object, purpose, authorizationContext,
				authorizationSubject
			}
		);
	}

	private static Dictionary<string, IEnumerable<string>> PopulateAdministratorAuthorizationContext(
		string purpose, NounQualifier @object, Noun subject = null )
	{
		Dictionary<string, IEnumerable<string>> authorizationContext = new ()
		{
			[AdministrativeAccessControlContextKeys.ObjectType] = new[] { @object.Type },
			[AdministrativeAccessControlContextKeys.ObjectIdentifier] = new[] { @object.Identifier },
			[AdministrativeAccessControlContextKeys.ObjectDomain] = new[] { @object.Domain },
			[AdministrativeAccessControlContextKeys.Purpose] = new[] { purpose },
		};

		if( subject is null ) return authorizationContext;

		authorizationContext[AdministrativeAccessControlContextKeys.SubjectType] = new[] { subject.Type };
		authorizationContext[AdministrativeAccessControlContextKeys.SubjectIdentifier] =
			new[] { subject.Identifier };

		return authorizationContext;
	}

	public Task<Permissions> IsAuthorizedAsync( Noun subject, string action, DomainObject @object,
												IDictionary<string, IEnumerable<string>> context, string purpose )
	{
		return IsAuthorizedAsync( subject, action, @object.ToNounQualifier(), context, purpose );
	}

	public async Task<Permissions> IsAuthorizedAsync( Noun subject, string action, NounQualifier @object, IDictionary<string, IEnumerable<string>> context, string purpose )
	{
		ThrowIfInvalid( Validate( purpose, @object, subject ) );

		action.Validate();

		IEnumerable<string> effectiveRoles = await _principalRoleProvider.GetPrincipalRolesAsync(subject.Identifier)
																		.ConfigureAwait( false );

		return await ReadAsync(
					async ( dataSession, ctx ) =>
					{
						Permissions effectivePermission =
							await ctx.@this.GetEffectivePermissionAsync( ctx.subject, ctx.effectiveRoles, ctx.action,
																		ctx.@object, ctx.context, ctx.purpose,
																		dataSession )
									.ConfigureAwait( false );

						return effectivePermission ==
								Permissions.Allowed
									? Permissions.Allowed
									: Permissions.Denied;
					},
					new { @this = this, subject, action, @object = @object, context, purpose, effectiveRoles }
				).ConfigureAwait( false );
	}

	public Task<Permissions> IsAuthorizedAsync( Noun subject, IEnumerable<string> effectiveRoles, string action,
												DomainObject @object,
												IDictionary<string, IEnumerable<string>> context, string purpose )
	{
		ThrowIfInvalid( Validate( purpose, @object.ToNounQualifier(), subject ) );

		action.Validate();

		if( effectiveRoles == null ) throw new ArgumentNullException( nameof(effectiveRoles) );

		return ReadAsync(
			async ( dataSession, ctx ) =>
			{
				Permissions effectivePermissions =
					await ctx.@this.GetEffectivePermissionAsync( ctx.subject, ctx.effectiveRoles, ctx.action,
																ctx.@object.ToNounQualifier(), ctx.context, ctx.purpose,
																dataSession )
							.ConfigureAwait( false );

				if( effectivePermissions == Permissions.Denied )
					return effectivePermissions;

				return ( effectivePermissions & Permissions.Allowed ) == Permissions.Allowed
							? Permissions.Allowed
							: Permissions.Denied;
			},
			new { @this = this, subject, effectiveRoles, action, @object, context, purpose }
		);
	}

	// Validates a purpose and a scope. A scope's fields narrow it from left to right, so an identifier needs a
	// type and a domain: an object belongs to exactly one domain, and two objects with the same identifier in
	// two domains are two objects. Every other combination is valid: (domain, type, empty) is a type in the
	// domain, (domain, empty, empty) the domain, (empty, type, empty) the type in every domain, and (empty,
	// empty, empty) every domain. A null field means the same as an empty one.
	private static OneOf<Unit, PossibleErrors<ArgumentException, ArgumentNullException>> Validate(
		string purpose, NounQualifier @object )
	{
		if( string.IsNullOrWhiteSpace( purpose ) )
			return new PossibleErrors<ArgumentException, ArgumentNullException>(
				new ArgumentException( ExceptionMessages.VALUE_CANNOT_BE_NULL_OR_WHITESPACE, nameof(purpose) )
			);

		if( @object is null )
			return new PossibleErrors<ArgumentException, ArgumentNullException>(
				new ArgumentNullException( nameof(@object) )
			);

		if( string.IsNullOrWhiteSpace( @object.Identifier ) )
			return Unit.Value;

		if( string.IsNullOrWhiteSpace( @object.Type ) )
			return new PossibleErrors<ArgumentException, ArgumentNullException>(
				new ArgumentException( ExceptionMessages.OBJECT_IDENTIFIER_REQUIRES_TYPE, nameof(@object) )
			);

		if( string.IsNullOrWhiteSpace( @object.Domain ) )
			return new PossibleErrors<ArgumentException, ArgumentNullException>(
				new ArgumentException( ExceptionMessages.OBJECT_IDENTIFIER_REQUIRES_DOMAIN, nameof(@object) )
			);

		return Unit.Value;
	}

	// Validates a purpose, a scope and a subject; see the overload above for the scope.
	private static OneOf<Unit, PossibleErrors<ArgumentException, ArgumentNullException>> Validate(
		string purpose, NounQualifier @object, Noun subject )
	{
		OneOf<Unit, PossibleErrors<ArgumentException, ArgumentNullException>> result = Validate( purpose, @object );

		if( !result.Is<Unit>() )
			return result;

		if( subject is null )
			return new PossibleErrors<ArgumentException, ArgumentNullException>(
				new ArgumentNullException( nameof(subject) )
			);

		return subject.Validate( nameof(subject) );
	}

	// Throws the exception a Validate method returned, if it returned one. Every public member calls its
	// Validate method through this, before it reads or writes anything.
	private static void ThrowIfInvalid( OneOf<Unit, PossibleErrors<ArgumentException, ArgumentNullException>> result )
	{
		if( result.Is<Unit>() )
			return;

		PossibleErrors<ArgumentException, ArgumentNullException> errors = result.Second;

		// An ArgumentNullException is also an ArgumentException, so look at the more specific one first.
		throw (ArgumentException)errors.Second ?? errors.First ??
			new ArgumentException( ExceptionMessages.VALUE_CANNOT_BE_NULL_OR_WHITESPACE );
	}

	public Task<IEnumerable<AccessControlEntry>> GetAccessControlEntriesAsync(
		string purpose, DomainObject @object, Noun subject )
	{
		return GetAccessControlEntriesAsync(purpose, @object.ToNounQualifier(), subject);
	}

	public async Task<IEnumerable<AccessControlEntry>> GetAccessControlEntriesAsync( string purpose, NounQualifier @object, Noun subject )
	{
		ThrowIfInvalid( Validate( purpose, @object, subject ) );

		Dictionary<string, IEnumerable<string>> authorizationContext =
			PopulateAdministratorAuthorizationContext( purpose, @object, subject );

		Noun authorizationSubject = GetCurrentSubject();

		return await ReadAsync(
					async ( dataSession, ctx ) =>
					{
						bool allowed = false;

						switch( ctx.@this._options.AdministrativeActionGrantees )
						{
							case AdministrativeActionGrantees.Administrators:

								allowed = ctx.@this.UserIsAdministrator();

								break;

							case AdministrativeActionGrantees.AllowedUsers:

								Permissions effectivePermissions =
									await ctx.@this.GetEffectivePermissionAsync(
												ctx.authorizationSubject,
												await ctx.@this._principalRoleProvider
														.GetPrincipalRolesAsync( ctx.authorizationSubject.Identifier )
														.ConfigureAwait( false ),
												AdministrativeActions.ViewPermissions,
												ctx.@object,
												ctx.authorizationContext,
												ctx.purpose,
												dataSession
											)
											.ConfigureAwait( false );

								allowed =
									( // users with permissions are allowed to manage permissions
										effectivePermissions == Permissions.Allowed
									) ||
									( ctx.@this.UserIsAdministrator() &&
									effectivePermissions != Permissions.Denied );

								break;

							case AdministrativeActionGrantees.Subject:

								allowed = ctx.subject != null &&
										ctx.subject.Type == SubjectTypes.User &&
										!string.IsNullOrEmpty( ctx.subject.Identifier ) &&
										ctx.authorizationSubject.Identifier ==
										ctx.subject.Identifier;

								break;
						}

						if( !allowed )
						{
							throw new NotAuthorized();
						}

						return await dataSession.GetAccessControlEntriesAsync( ctx.purpose, ctx.@object, ctx.subject )
												.ConfigureAwait( false );
					},
					new
					{
						@this = this, subject, @object = @object, purpose, authorizationContext,
						authorizationSubject
					}
				).ConfigureAwait( false );
	}

	public Task<IDictionary<Noun, IEnumerable<AccessControlEntry>>> GetAccessControlListsAsync( string purpose, DomainObject @object )
	{
		return GetAccessControlListsAsync( purpose, @object.ToNounQualifier() );
	}

	public async Task<IDictionary<Noun, IEnumerable<AccessControlEntry>>> GetAccessControlListsAsync( string purpose, NounQualifier @object )
	{
		ThrowIfInvalid( Validate( purpose, @object ) );

		Dictionary<string, IEnumerable<string>> authorizationContext =
			PopulateAdministratorAuthorizationContext( purpose, @object );

		Noun authorizationSubject = GetCurrentSubject();

		return await ReadAsync(
					async ( dataSession, ctx ) =>
					{
						bool allowed = false;

						switch( ctx.@this._options.AdministrativeActionGrantees )
						{
							case AdministrativeActionGrantees.Administrators:

								allowed = ctx.@this.UserIsAdministrator();

								break;

							case AdministrativeActionGrantees.AllowedUsers:

								Permissions effectivePermissions =
									await ctx.@this.GetEffectivePermissionAsync(
										ctx.authorizationSubject,
										await ctx.@this._principalRoleProvider
												.GetPrincipalRolesAsync( ctx.authorizationSubject.Identifier )
												.ConfigureAwait( false ),
										AdministrativeActions.ViewPermissions,
										ctx.@object,
										ctx.authorizationContext,
										ctx.purpose,
										dataSession
									).ConfigureAwait( false );

								allowed =
									( // users with permissions are allowed to manage permissions
										effectivePermissions == Permissions.Allowed
									) ||
									( ctx.@this.UserIsAdministrator() &&
									effectivePermissions != Permissions.Denied );

								break;

							case AdministrativeActionGrantees.Subject:

								allowed = false;

								break;
						}

						if( !allowed )
						{
							throw new NotAuthorized();
						}

						return await dataSession.GetAccessControlListsAsync( ctx.purpose, ctx.@object )
												.ConfigureAwait( false );
					},
					new
					{
						@this = this, @object, purpose, authorizationContext,
						authorizationSubject
					}
				).ConfigureAwait( false );
	}

	private static async Task Insert( AccessControlEntryDefinition entry, string purpose, NounQualifier @object,
									Noun subject, IAuthorizedDataStore dataStore, IdentifierGenerator idGenerator,
									IPrincipalIdentity principal )
	{
		string identifier = idGenerator.GetNext();

		if( await dataStore.AccessControlEntryExistsAsync( identifier ).ConfigureAwait( false ) )
			throw new DuplicateIdentifierException( "Identifier generator returned duplicated key." );

		AccessControlEntry ace = new ()
		{
			Identifier = identifier,
			Definition = entry,
			Registration = new ActionContext<Reference>()
			{
				Timestamp = DateTime.UtcNow,
				Actor = new Reference()
				{
					Type = "USER",
					Identifier = principal.Identifier
				}
			}
		};

		await dataStore.InsertAsync( purpose, @object, subject, ace ).ConfigureAwait( false );
	}

	private static async Task SetAccessControlEntries( string purpose, NounQualifier @object, Noun subject,
														IEnumerable<AccessControlEntryDefinition> entries,
														IAuthorizedDataStore dataSession,
														IPrincipalIdentity currentUser,
														IdentifierGenerator identifierGenerator )
	{
		IEnumerable<AccessControlEntry> existingEntries =
			await dataSession.GetAccessControlEntriesAsync( purpose, @object, subject ).ConfigureAwait( false );

		await dataSession.DeleteAccessControlEntriesAsync( purpose, @object, subject ).ConfigureAwait( false );

		foreach( AccessControlEntryDefinition definition in entries )
		{
			AccessControlEntry existingEntry =
				existingEntries.FirstOrDefault(
					x =>
						x.Definition.Action == definition.Action &&
						x.Definition.Permissions == definition.Permissions
				);

			if( existingEntry is null )
			{
				await Insert( definition, purpose, @object, subject, dataSession, identifierGenerator, currentUser )
					.ConfigureAwait( false );
			}
			else
			{
				await dataSession.InsertAsync( purpose, @object, subject,
												existingEntry with
												{
													Definition = definition,
													LastUpdate = new ActionContext<Reference>()
													{
														Actor = new Reference()
														{
															Type = "USER",
															Identifier = currentUser.Identifier
														},
														Timestamp = DateTime.UtcNow
													}
												} ).ConfigureAwait( false );
			}
		}
	}

	public Task SetAccessControlEntriesAsync( string purpose, DomainObject @object, Noun subject,
													IEnumerable<AccessControlEntryDefinition> entries )
	{
		return SetAccessControlEntriesAsync( purpose, @object.ToNounQualifier(), subject, entries );
	}

	public async Task SetAccessControlEntriesAsync( string purpose, NounQualifier @object, Noun subject, IEnumerable<AccessControlEntryDefinition> entries )
	{
		ThrowIfInvalid( Validate( purpose, @object, subject ) );

		// ReSharper disable once PossibleMultipleEnumeration
		foreach( AccessControlEntryDefinition entry in entries )
		{
			entry.Validate( nameof(entries) );
		}

		Dictionary<string, IEnumerable<string>> authorizationContext =
			PopulateAdministratorAuthorizationContext( purpose, @object );

		Noun authorizationSubject = GetCurrentSubject();

		// ReSharper disable once PossibleMultipleEnumeration
		await CheckSetAceAuthorizationAsync( purpose, @object, authorizationContext, authorizationSubject )
			.ConfigureAwait( false );

		await WriteAsync(
			async ( dataSession, ctx ) =>
			{
				// Before reading the entries to replace; see WriteOptions.
				await dataSession.LockObjectAsync( ctx.@object ).ConfigureAwait( false );

				await SetAccessControlEntries( ctx.purpose, ctx.@object, ctx.subject, ctx.entries, dataSession,
												ctx.@this._sessionUserIdentityAccessor.GetPrincipalIdentity(),
												ctx.@this._identifierGenerator )
					.ConfigureAwait( false );
			},
			new
			{
				@this = this, @object, purpose, subject, entries, authorizationContext, authorizationSubject
			}
		).ConfigureAwait( false );
	}

	public Task SetAccessControlListsAsync( string purpose, DomainObject @object,
												IDictionary<Noun, IEnumerable<AccessControlEntryDefinition>> accessControlLists )
	{
		return SetAccessControlListsAsync( purpose, @object.ToNounQualifier(), accessControlLists );
	}

	public async Task SetAccessControlListsAsync( string purpose, NounQualifier @object, IDictionary<Noun, IEnumerable<AccessControlEntryDefinition>> accessControlLists )
	{
		ThrowIfInvalid( Validate( purpose, @object ) );

		foreach( KeyValuePair<Noun,IEnumerable<AccessControlEntryDefinition>> list in accessControlLists )
		{
			list.Key.ValidateSpecification( "subject" );

			// ReSharper disable once PossibleMultipleEnumeration
			foreach( AccessControlEntryDefinition entry in list.Value )
			{
				entry.Validate( nameof(accessControlLists) );
			}
		}

		Dictionary<string, IEnumerable<string>> authorizationContext =
			PopulateAdministratorAuthorizationContext( purpose, @object );

		Noun authorizationSubject = GetCurrentSubject();

		// ReSharper disable once PossibleMultipleEnumeration
		await CheckSetAceAuthorizationAsync( purpose, @object, authorizationContext, authorizationSubject )
			.ConfigureAwait( false );

		await WriteAsync(
			async ( dataSession, ctx ) =>
			{
				// One lock for every subject's list, taken before any of them is read; see WriteOptions.
				await dataSession.LockObjectAsync( ctx.@object ).ConfigureAwait( false );

				foreach( KeyValuePair<Noun, IEnumerable<AccessControlEntryDefinition>> list in
						ctx.accessControlLists )
				{
					await SetAccessControlEntries( ctx.purpose, ctx.@object, list.Key, list.Value, dataSession,
													ctx.@this._sessionUserIdentityAccessor.GetPrincipalIdentity(),
													ctx.@this._identifierGenerator )
						.ConfigureAwait( false );
				}
			},
			new
			{
				@this = this, @object, purpose, accessControlLists = accessControlLists, authorizationContext, authorizationSubject
			}
		).ConfigureAwait( false );
	}
}