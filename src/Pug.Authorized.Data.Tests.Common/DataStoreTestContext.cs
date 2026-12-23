using System;
using System.Threading.Tasks;
using Pug.Application.Data;
using Xunit;

namespace Pug.Authorized.Data.Tests.Common;

/// <summary>
/// A class fixture that gives one test class an empty data store of one provider, and an
/// <see cref="IAuthorized"/> that uses it.
/// </summary>
/// <remarks>
/// Each provider's test project derives a fixture from this class and implements
/// <see cref="CreateDataStoreAsync"/> and <see cref="DeleteDataStoreAsync"/>. xUnit creates one fixture for
/// each test class that uses it, so every test class gets a store of its own.
/// </remarks>
/// <typeparam name="TDataStore">The provider's data store type, so that provider-specific tests can use it directly.</typeparam>
public abstract class DataStoreTestContext<TDataStore> : IAsyncLifetime
	where TDataStore : class, IApplicationData<IAuthorizedDataStore>
{
	public const string Purpose = "TEST";

	private readonly TestPrincipalIdentityAccessor _principalIdentityAccessor = new ();
	private readonly DefaultIdentifierGenerator _identifierGenerator = new ();

	public DateTime TestStartDateTime { get; } = DateTime.Now;

	public TDataStore DataStore { get; private set; }

	public IAuthorized Authorized { get; private set; }

	public string GenerateNewIdentifier() => _identifierGenerator.GetNext();

	/// <summary>Makes <paramref name="principal"/>, one of <see cref="TestPrincipals"/>, the current user.</summary>
	public void SetCurrentUser( string principal ) => _principalIdentityAccessor.Principal = principal;

	/// <summary>Creates an empty store, schema included, that no other fixture uses.</summary>
	protected abstract Task<TDataStore> CreateDataStoreAsync();

	/// <summary>Deletes the store that <see cref="CreateDataStoreAsync"/> created.</summary>
	protected abstract Task DeleteDataStoreAsync();

	public async Task InitializeAsync()
	{
		DataStore = await CreateDataStoreAsync();

		Authorized = new Authorized(
				new Options
				{
					ManagementDomain = string.Empty,
					AdministratorRole = TestPrincipals.AdministratorRole,
					AdministrativeActionGrantees = AdministrativeActionGrantees.AllowedUsers
				},
				_identifierGenerator,
				_principalIdentityAccessor,
				new TestPrincipalRoleProvider(),
				DataStore
			);
	}

	public Task DisposeAsync() => DeleteDataStoreAsync();
}
