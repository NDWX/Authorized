using Microsoft.Extensions.DependencyInjection;
using Pug.Application.Data;
using Pug.Application.Security;
using Pug.Authorized.Data;

namespace Pug.Authorized.DependencyInjection;

// ReSharper disable once UnusedType.Global
public static class IServiceCollectionExtensions
{
	/// <summary>
	/// Registers the <see cref="Authorized"/> class as a singleton, and <see cref="IAuthorized"/> as the same instance.
	/// </summary>
	/// <remarks>
	/// The container must also hold an <see cref="IPrincipalIdentityAccessor"/> (or an <see cref="ISessionUserIdentityAccessor"/>),
	/// an <see cref="IPrincipalRoleProvider"/> (or an <see cref="IUserRoleProvider"/>), and an
	/// <see cref="IApplicationData{TDataStore}"/> of <see cref="IAuthorizedDataStore"/>. They are looked up when
	/// <see cref="Authorized"/> or <see cref="IAuthorized"/> is first resolved.
	/// </remarks>
	public static IServiceCollection AddAuthorized(
		this IServiceCollection serviceCollection, Options options, IdentifierGenerator identifierGenerator
	)
	{
		serviceCollection.AddSingleton( provider =>
			{
				IPrincipalIdentityAccessor? principalIdentityAccessor =
					provider.GetService<IPrincipalIdentityAccessor>();
				
				if( principalIdentityAccessor is null )
					principalIdentityAccessor =
					provider.GetService<ISessionUserIdentityAccessor>();
				
				if( principalIdentityAccessor is null )
					throw new InvalidOperationException( "Principal identity accessor is not registered" );

				IPrincipalRoleProvider? userRoleProvider =
					provider.GetService<IPrincipalRoleProvider>();

				if( userRoleProvider is null )
				{
					IUserRoleProvider? roleProvider = provider.GetService<IUserRoleProvider>();
					
					if( roleProvider is null )
						throw new InvalidOperationException( "Principal role provider is not registered" );
					
					userRoleProvider = new UserRoleProviderAdapter( roleProvider );
				}

				IApplicationData<IAuthorizedDataStore>? applicationData =
					provider.GetService<IApplicationData<IAuthorizedDataStore>>();

				return new Authorized(
					options,
					identifierGenerator,
					principalIdentityAccessor,
					userRoleProvider,
					applicationData
				);

			}
		);

		// Forward the interface to the singleton above, so that a host injecting IAuthorized and one injecting the
		// Authorized class share one instance.
		serviceCollection.AddSingleton<IAuthorized>( provider => provider.GetRequiredService<Authorized>() );

		return serviceCollection;
	}
}