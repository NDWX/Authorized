using Pug.Authorize.Data.SqlLite;
using Pug.Authorized.Data.Tests.Common;
using Xunit;

namespace Pug.Authorized.Data.SqlLite.Tests;

/// <summary>Runs the data-store contract tests on the SQLite provider.</summary>
public class SqliteDataStoreContractTests
	: DataStoreContractTests<AuthorizationDataStore>, IClassFixture<SqliteTestContext>
{
	public SqliteDataStoreContractTests( SqliteTestContext testContext ) : base( testContext )
	{
	}
}

/// <summary>Runs the business-logic contract tests on the SQLite provider.</summary>
public class SqliteAuthorizedContractTests
	: AuthorizedContractTests<AuthorizationDataStore>, IClassFixture<SqliteTestContext>
{
	public SqliteAuthorizedContractTests( SqliteTestContext testContext ) : base( testContext )
	{
	}
}
