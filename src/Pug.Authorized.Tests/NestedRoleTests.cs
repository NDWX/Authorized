using System;
using System.Collections.Generic;
using System.Threading.Tasks;
using Pug.Application.Security;
using Pug.Authorized.Tests.Mock;
using Xunit;

namespace Pug.Authorized.Tests;

/// <summary>
/// Permission checks for a principal whose roles are nested, through <see cref="NestedRoleProvider"/>: the user is a
/// member of TEAM, TEAM of DEPARTMENT, and DEPARTMENT of COMPANY.
/// </summary>
/// <remarks>
/// <see cref="Authorized"/> checks each role the role provider returns, and does not look up the roles of those
/// roles. Nested roles therefore count when the role provider returns them, as one that resolves membership
/// transitively does, and do not count when it returns only direct roles. Each test uses its own domain, so that no
/// test's entries answer another's check.
/// </remarks>
public class NestedRoleTests : IClassFixture<StandardTestContext>
{
	private const string Purpose = "TEST";

	private static readonly Noun User = new () { Type = SubjectTypes.User, Identifier = NestedRoleProvider.User };

	private static readonly Dictionary<string, IEnumerable<string>> NoContext = new ();

	private readonly NestedRoleProvider _roleProvider = new ();
	private readonly Authorized _authorized;

	public NestedRoleTests( StandardTestContext testContext )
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

	private static Noun Group( string role ) => new () { Type = SubjectTypes.Group, Identifier = role };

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

	private Task<Permissions> CheckAsync( Noun subject, NounQualifier @object ) =>
		( (IAuthorized)_authorized ).IsAuthorizedAsync( subject, "READ", @object, NoContext, Purpose );

	[Theory]
	[InlineData( NestedRoleProvider.Team )]
	[InlineData( NestedRoleProvider.Department )]
	[InlineData( NestedRoleProvider.Company )]
	public async Task GrantToARoleAtAnyLevelShouldAllowTheUser( string role )
	{
		NounQualifier @object = NewObject();
		await SetAsync( @object, Group( role ), Permissions.Allowed );

		Assert.Equal( Permissions.Allowed, await CheckAsync( User, @object ) );
	}

	[Fact]
	public async Task DenialToAnOuterRoleShouldOverrideAGrantToTheDirectRole()
	{
		NounQualifier @object = NewObject();
		await SetAsync( @object, Group( NestedRoleProvider.Team ), Permissions.Allowed );
		await SetAsync( @object, Group( NestedRoleProvider.Company ), Permissions.Denied );

		Assert.Equal( Permissions.Denied, await CheckAsync( User, @object ) );
	}

	[Fact]
	public async Task DenialToTheDirectRoleShouldOverrideAGrantToAnOuterRole()
	{
		NounQualifier @object = NewObject();
		await SetAsync( @object, Group( NestedRoleProvider.Company ), Permissions.Allowed );
		await SetAsync( @object, Group( NestedRoleProvider.Team ), Permissions.Denied );

		Assert.Equal( Permissions.Denied, await CheckAsync( User, @object ) );
	}

	[Fact]
	public async Task DenialToAnOuterRoleShouldOverrideTheUsersOwnGrant()
	{
		NounQualifier @object = NewObject();
		await SetAsync( @object, User, Permissions.Allowed );
		await SetAsync( @object, Group( NestedRoleProvider.Department ), Permissions.Denied );

		Assert.Equal( Permissions.Denied, await CheckAsync( User, @object ) );
	}

	[Fact]
	public async Task OuterRoleGrantAtABroaderScopeShouldAllowTheUser()
	{
		NounQualifier @object = NewObject();
		await SetAsync( @object with { Type = string.Empty, Identifier = string.Empty },
						Group( NestedRoleProvider.Company ), Permissions.Allowed );

		Assert.Equal( Permissions.Allowed, await CheckAsync( User, @object ) );
	}

	[Fact]
	public async Task GroupSubjectShouldCountTheRolesItIsAMemberOf()
	{
		NounQualifier @object = NewObject();
		await SetAsync( @object, Group( NestedRoleProvider.Company ), Permissions.Allowed );

		Assert.Equal( Permissions.Allowed, await CheckAsync( Group( NestedRoleProvider.Team ), @object ) );
	}

	[Fact]
	public async Task EffectiveRolesOverloadShouldCountOnlyTheRolesPassedIn()
	{
		NounQualifier @object = NewObject();
		await SetAsync( @object, Group( NestedRoleProvider.Company ), Permissions.Allowed );

		Assert.Equal( Permissions.Denied,
					await _authorized.IsAuthorizedAsync( User, new[] { NestedRoleProvider.Team }, "READ", @object,
														NoContext, Purpose ) );
		Assert.Equal( Permissions.Allowed,
					await _authorized.IsAuthorizedAsync(
						User, new[] { NestedRoleProvider.Team, NestedRoleProvider.Department, NestedRoleProvider.Company },
						"READ", @object, NoContext, Purpose ) );
	}

	[Fact]
	public async Task OuterRolesShouldNotCountWhenTheRoleProviderReturnsOnlyDirectRoles()
	{
		NounQualifier @object = NewObject();
		await SetAsync( @object, Group( NestedRoleProvider.Company ), Permissions.Allowed );
		_roleProvider.Transitive = false;

		Assert.Equal( Permissions.Denied, await CheckAsync( User, @object ) );
	}
}
