using System;
using System.Collections.Generic;
using System.Threading.Tasks;
using Pug.Application.Security;
using Pug.Authorized.Tests.Mock;
using Xunit;

namespace Pug.Authorized.Tests;

/// <summary>
/// How a subject's own entries and its roles' entries combine (GitHub issue #8): a denial for the subject or for any
/// role gives Denied, in both <see cref="IAuthorized.IsAuthorizedAsync(Noun,string,NounQualifier,IDictionary{string,IEnumerable{string}},string)"/>
/// and the <c>effectiveRoles</c> overload that only <see cref="Authorized"/> has. The <c>effectiveRoles</c> overload
/// counts only the roles passed in and never asks the role provider.
/// </summary>
/// <remarks>
/// The subject is <see cref="DummyUserRoleProvider._user"/>, whose role provider roles are USERS and GROUP1. Each
/// test uses its own domain, so that no test's entries answer another's check.
/// </remarks>
public class RoleResolutionTests : IClassFixture<StandardTestContext>
{
	private const string Purpose = "TEST";
	private const string ProviderRole = "GROUP1";

	private static readonly Noun User = new () { Type = SubjectTypes.User, Identifier = DummyUserRoleProvider._user };

	private static readonly Dictionary<string, IEnumerable<string>> NoContext = new ();

	private readonly CountingRoleProvider _roleProvider = new ();
	private readonly Authorized _authorized;

	public RoleResolutionTests( StandardTestContext testContext )
	{
		// The administrator sets the entries; it is in the ADMINISTRATORS role of the role provider.
		_authorized = new Authorized(
			new Options
			{
				AdministratorRole = "ADMINISTRATORS",
				AdministrativeActionGrantees = AdministrativeActionGrantees.AllowedUsers
			},
			new DefaultIdentifierGenerator(),
			new DummySessionUserIdentityAccessor { User = DummyUserRoleProvider._administrator },
			_roleProvider,
			testContext.DataStore );
	}

	private static NounQualifier NewObject() =>
		new () { Domain = $"D{Guid.NewGuid():N}", Type = "DOCUMENT", Identifier = "D1" };

	private static string NewRole() => $"R{Guid.NewGuid():N}";

	private Task SetAsync( NounQualifier @object, Noun subject, Permissions permissions ) =>
		_authorized.SetAccessControlEntriesAsync(
			Purpose, @object, subject,
			new[]
			{
				new AccessControlEntryDefinition
				{
					Action = "READ", Permissions = permissions, Context = Array.Empty<AccessControlContextEntry>()
				}
			} );

	private static Noun Group( string role ) => new () { Type = SubjectTypes.Group, Identifier = role };

	private Task<Permissions> CheckAsync( NounQualifier @object ) =>
		( (IAuthorized)_authorized ).IsAuthorizedAsync( User, "READ", @object, NoContext, Purpose );

	private Task<Permissions> CheckAsync( NounQualifier @object, params string[] effectiveRoles ) =>
		_authorized.IsAuthorizedAsync( User, effectiveRoles, "READ", @object, NoContext, Purpose );

	[Fact]
	public async Task ProviderRoleDenialShouldOverrideTheSubjectsGrant()
	{
		NounQualifier @object = NewObject();
		await SetAsync( @object, User, Permissions.Allowed );
		await SetAsync( @object, Group( ProviderRole ), Permissions.Denied );

		Assert.Equal( Permissions.Denied, await CheckAsync( @object ) );
	}

	[Fact]
	public async Task EffectiveRolesOverloadShouldIgnoreTheRoleProvidersRoles()
	{
		NounQualifier @object = NewObject();
		await SetAsync( @object, User, Permissions.Allowed );
		await SetAsync( @object, Group( ProviderRole ), Permissions.Denied );

		// The role provider's GROUP1 is denied, but it counts only when the caller passes it.
		Assert.Equal( Permissions.Allowed, await CheckAsync( @object, Array.Empty<string>() ) );
		Assert.Equal( Permissions.Denied, await CheckAsync( @object, ProviderRole ) );
	}

	[Fact]
	public async Task CallerRoleDenialShouldOverrideTheSubjectsGrant()
	{
		NounQualifier @object = NewObject();
		string callerRole = NewRole();
		await SetAsync( @object, User, Permissions.Allowed );
		await SetAsync( @object, Group( callerRole ), Permissions.Denied );

		Assert.Equal( Permissions.Denied, await CheckAsync( @object, callerRole ) );
	}

	[Fact]
	public async Task OneCallerRolesDenialShouldOverrideAnotherCallerRolesGrant()
	{
		NounQualifier @object = NewObject();
		string allowedRole = NewRole();
		string deniedRole = NewRole();
		await SetAsync( @object, Group( allowedRole ), Permissions.Allowed );
		await SetAsync( @object, Group( deniedRole ), Permissions.Denied );

		Assert.Equal( Permissions.Denied, await CheckAsync( @object, allowedRole, deniedRole ) );
	}

	[Fact]
	public async Task CallerRoleGrantShouldAllowWithoutAnyDenial()
	{
		NounQualifier @object = NewObject();
		string callerRole = NewRole();
		await SetAsync( @object, Group( callerRole ), Permissions.Allowed );

		Assert.Equal( Permissions.Allowed, await CheckAsync( @object, callerRole ) );
		Assert.Equal( Permissions.Denied, await CheckAsync( @object ) );
	}

	[Fact]
	public async Task NounQualifierOverloadShouldResolveBroaderScopes()
	{
		NounQualifier @object = NewObject();
		string callerRole = NewRole();
		await SetAsync( @object with { Identifier = string.Empty }, Group( callerRole ), Permissions.Allowed );

		Assert.Equal( Permissions.Allowed, await CheckAsync( @object, callerRole ) );
	}

	[Fact]
	public async Task RoleProviderShouldBeAskedOnceForEachCheckThatUsesIt()
	{
		NounQualifier @object = NewObject();
		await SetAsync( @object, User, Permissions.Allowed );

		_roleProvider.ResetCount();
		await CheckAsync( @object );
		Assert.Equal( 1, _roleProvider.RolesRequests );

		_roleProvider.ResetCount();
		await CheckAsync( @object, NewRole() );
		Assert.Equal( 0, _roleProvider.RolesRequests );

		_roleProvider.ResetCount();
		await _authorized.GetAccessControlEntriesAsync( Purpose, @object, User );
		Assert.Equal( 1, _roleProvider.RolesRequests );
	}
}
