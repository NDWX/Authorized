using Pug.Authorized.Data.Tests.Common;
using Xunit;

namespace Pug.Authorized.Data.PostgreSql.AdoNet.Tests;

/// <summary>Runs the data-store contract tests on the PostgreSQL ADO.NET provider.</summary>
public class PostgresDataStoreContractTests
	: DataStoreContractTests<AuthorizationDataStore>, IClassFixture<PostgresTestContext>
{
	public PostgresDataStoreContractTests( PostgresTestContext testContext ) : base( testContext )
	{
	}
}

/// <summary>Runs the business-logic contract tests on the PostgreSQL ADO.NET provider.</summary>
public class PostgresAuthorizedContractTests
	: AuthorizedContractTests<AuthorizationDataStore>, IClassFixture<PostgresTestContext>
{
	public PostgresAuthorizedContractTests( PostgresTestContext testContext ) : base( testContext )
	{
	}
}
