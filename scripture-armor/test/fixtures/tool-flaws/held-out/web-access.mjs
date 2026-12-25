// Blind samples for the family "web-access": written from the list of tool names and
// sentences only, before the checks were read. Each bad file holds one flaw and the line
// it is on; each good file must stay quiet. Every host, name and password is made up.
export default {
  'colosseum-f-001': {
    bad: [
      ['src/server.ts', `import { readFileSync } from 'node:fs';
import { ApolloServer } from '@apollo/server';
import { startStandaloneServer } from '@apollo/server/standalone';
import { resolvers } from './resolvers';
import { createContext, Context } from './context';

const typeDefs = readFileSync('./schema.graphql', 'utf8');

async function main() {
  const server = new ApolloServer<Context>({
    typeDefs,
    resolvers,
    introspection: true,
    formatError: (error) => ({ message: error.message }),
  });

  const { url } = await startStandaloneServer(server, {
    listen: { port: Number(process.env.PORT ?? 4000) },
    context: createContext,
  });
  console.log(\`Shop API ready at \${url}\`);
}

main();
`, 13],
      ['deploy/router.yaml', `supergraph:
  listen: 0.0.0.0:4000
  path: /graphql
  introspection: true
headers:
  all:
    request:
      - propagate:
          matching: ^x-tenant-.*
cors:
  origins:
    - https://shop.example.com
limits:
  max_depth: 12
  max_height: 200
telemetry:
  instrumentation:
    spans:
      mode: spec_compliant
`, 4],
      ['src/main/resources/application.yml', `spring:
  application:
    name: orders
  datasource:
    url: jdbc:postgresql://db.corp.example:5432/orders
    username: \${DB_USER}
    password: \${DB_PASSWORD}
  graphql:
    path: /graphql
    schema:
      introspection:
        enabled: true
server:
  port: 8080
logging:
  level:
    root: info
`, 12],
      ['infra/api.yaml', `AWSTemplateFormatVersion: '2010-09-09'
Description: Field service API

Resources:
  FieldApi:
    Type: AWS::AppSync::GraphQLApi
    Properties:
      Name: field-service
      AuthenticationType: AMAZON_COGNITO_USER_POOLS
      IntrospectionConfig: ENABLED
      QueryDepthLimit: 10
      UserPoolConfig:
        UserPoolId: !Ref UserPool
        AwsRegion: !Ref AWS::Region
        DefaultAction: ALLOW

  FieldSchema:
    Type: AWS::AppSync::GraphQLSchema
    Properties:
      ApiId: !GetAtt FieldApi.ApiId
      DefinitionS3Location: ./schema.graphql
`, 10],
      ['config/lighthouse.php', `<?php

return [
    'route' => [
        'uri' => '/graphql',
        'name' => 'graphql',
        'middleware' => [
            Nuwave\\Lighthouse\\Http\\Middleware\\AcceptJson::class,
            Nuwave\\Lighthouse\\Http\\Middleware\\AttemptAuthentication::class,
        ],
    ],

    'schema_path' => base_path('graphql/schema.graphql'),

    'security' => [
        'max_query_complexity' => 250,
        'max_query_depth' => 8,
        'disable_introspection' => GraphQL\\Validator\\Rules\\DisableIntrospection::DISABLED,
    ],
];
`, 18],
      ['server/routes/schema.js', `const express = require('express');
const { printSchema } = require('graphql');
const { schema } = require('../graphql/schema');

const router = express.Router();

router.get('/healthz', (_req, res) => res.send('ok'));

// the mobile team reads the types from here
router.get('/schema.graphql', (_req, res) => res.type('text/plain').send(printSchema(schema)));

module.exports = router;
`, 10],
      ['cmd/api/main.go', `package main

import (
	"log"
	"net/http"
	"os"

	"github.com/99designs/gqlgen/graphql/handler"
	"github.com/99designs/gqlgen/graphql/handler/extension"
	"github.com/99designs/gqlgen/graphql/handler/transport"

	"example.com/shop/graph"
)

func main() {
	srv := handler.New(graph.NewExecutableSchema(graph.Config{Resolvers: &graph.Resolver{}}))
	srv.AddTransport(transport.Options{})
	srv.AddTransport(transport.POST{})
	srv.Use(extension.Introspection{})
	srv.Use(extension.FixedComplexityLimit(200))

	http.Handle("/query", srv)
	log.Fatal(http.ListenAndServe(":"+os.Getenv("PORT"), nil))
}
`, 19],
    ],
    good: [
      ['src/server.ts', `import { readFileSync } from 'node:fs';
import { ApolloServer } from '@apollo/server';
import depthLimit from 'graphql-depth-limit';
import { resolvers } from './resolvers';

const typeDefs = readFileSync('./schema.graphql', 'utf8');
const isProduction = process.env.NODE_ENV === 'production';

export const server = new ApolloServer({
  typeDefs,
  resolvers,
  introspection: !isProduction,
  hideSchemaDetailsFromClientErrors: isProduction,
  validationRules: [depthLimit(8)],
});
`],
      ['deploy/router.yaml', `supergraph:
  listen: 0.0.0.0:4000
  path: /graphql
  introspection: false
sandbox:
  enabled: false
homepage:
  enabled: false
cors:
  origins:
    - https://shop.example.com
limits:
  max_depth: 12
  max_height: 200
`],
      ['codegen.yml', `overwrite: true
schema: ./schema.graphql
documents: src/**/*.graphql
generates:
  src/gql/types.ts:
    plugins:
      - typescript
      - typescript-operations
      - typescript-react-apollo
    config:
      withHooks: true
  src/gql/introspection.json:
    plugins:
      - introspection
    config:
      minify: true
`],
      ['scripts/fetch-schema.mjs', `// Writes schema.graphql from the server on this computer, for the editor.
import { writeFile } from 'node:fs/promises';
import { buildClientSchema, getIntrospectionQuery, printSchema } from 'graphql';

const endpoint = process.env.GRAPHQL_URL ?? 'http://localhost:4000/graphql';

const response = await fetch(endpoint, {
  method: 'POST',
  headers: { 'content-type': 'application/json' },
  body: JSON.stringify({ query: getIntrospectionQuery() }),
});
const { data } = await response.json();

await writeFile('schema.graphql', printSchema(buildClientSchema(data)));
console.log('schema.graphql is up to date');
`],
      ['cmd/api/server.go', `package main

import (
	"net/http"
	"os"

	"github.com/99designs/gqlgen/graphql/handler"
	"github.com/99designs/gqlgen/graphql/handler/extension"
	"github.com/99designs/gqlgen/graphql/handler/transport"

	"example.com/shop/graph"
)

func newGraphHandler() http.Handler {
	srv := handler.New(graph.NewExecutableSchema(graph.Config{Resolvers: &graph.Resolver{}}))
	srv.AddTransport(transport.POST{})
	srv.Use(extension.FixedComplexityLimit(200))
	if os.Getenv("APP_ENV") == "development" {
		srv.Use(extension.Introspection{})
	}
	return srv
}
`],
      ['infra/api.yaml', `AWSTemplateFormatVersion: '2010-09-09'
Description: Field service API

Resources:
  FieldApi:
    Type: AWS::AppSync::GraphQLApi
    Properties:
      Name: field-service
      AuthenticationType: AMAZON_COGNITO_USER_POOLS
      IntrospectionConfig: DISABLED
      QueryDepthLimit: 10
      ResolverCountLimit: 50
      UserPoolConfig:
        UserPoolId: !Ref UserPool
        AwsRegion: !Ref AWS::Region
        DefaultAction: ALLOW
`],
    ],
  },
  'colosseum-f-002': {
    bad: [
      ['shop/urls.py', `from django.contrib import admin
from django.urls import include, path
from django.views.decorators.csrf import csrf_exempt
from graphene_django.views import GraphQLView

from shop.views import home

urlpatterns = [
    path("", home, name="home"),
    path("admin/", admin.site.urls),
    path("accounts/", include("accounts.urls")),
    path("graphql/", csrf_exempt(GraphQLView.as_view(graphiql=True))),
]
`, 12],
      ['api/src/graphql.ts', `import { ApolloServer } from '@apollo/server';
import depthLimit from 'graphql-depth-limit';
import { typeDefs } from './typeDefs';
import { resolvers } from './resolvers';

export function createGraphServer() {
  return new ApolloServer({
    typeDefs,
    resolvers,
    introspection: false,
    csrfPrevention: false,
    validationRules: [depthLimit(8)],
    cache: 'bounded',
  });
}
`, 11],
      ['src/main/resources/application-prod.properties', `server.port=8080
spring.application.name=orders
spring.datasource.url=jdbc:postgresql://db.corp.example:5432/orders
spring.datasource.username=\${DB_USER}
spring.datasource.password=\${DB_PASSWORD}
spring.graphql.path=/graphql
spring.graphql.schema.introspection.enabled=false
spring.graphql.graphiql.enabled=true
logging.level.root=INFO
`, 8],
      ['server.go', `package main

import (
	"log"
	"net/http"
	"os"

	"github.com/99designs/gqlgen/graphql/handler"
	"github.com/99designs/gqlgen/graphql/playground"

	"example.com/notes/graph"
)

const defaultPort = "8080"

func main() {
	port := os.Getenv("PORT")
	if port == "" {
		port = defaultPort
	}

	srv := handler.NewDefaultServer(graph.NewExecutableSchema(graph.Config{Resolvers: &graph.Resolver{}}))

	http.Handle("/", playground.Handler("GraphQL playground", "/query"))
	http.Handle("/query", srv)

	log.Printf("listening on port %s", port)
	log.Fatal(http.ListenAndServe(":"+port, nil))
}
`, 24],
      ['server/index.js', `const express = require('express');
const { graphqlHTTP } = require('express-graphql');
const schema = require('./schema');
const root = require('./root');

const app = express();

app.use(express.json({ limit: '100kb' }));
app.use('/graphql', graphqlHTTP({
  schema,
  rootValue: root,
  graphiql: true,
}));

app.listen(process.env.PORT || 4000);
`, 12],
      ['config/routes.rb', `Rails.application.routes.draw do
  devise_for :users

  mount GraphiQL::Rails::Engine, at: "/graphiql", graphql_path: "/graphql"
  post "/graphql", to: "graphql#execute"

  resources :articles, only: %i[index show]
  root "home#index"
end
`, 4],
      ['src/graphql/resolvers.js', `const { GraphQLError } = require('graphql');

const resolvers = {
  Query: {
    me: (_parent, _args, { user }) => user,
    products: (_parent, _args, { db }) => db.product.findMany({ take: 50 }),
  },
  Mutation: {
    updateProfile: async (_parent, { input }, { user, db }) => {
      if (!user) {
        throw new GraphQLError('Please sign in first', { extensions: { code: 'UNAUTHENTICATED' } });
      }
      return db.user.update({ where: { id: user.id }, data: { name: input.name } });
    },
    deleteUser: (_parent, { id }, { db }) => db.user.delete({ where: { id } }),
  },
};

module.exports = resolvers;
`, 15],
      ['src/invoices/invoice.resolver.ts', `import { UseGuards } from '@nestjs/common';
import { Args, ID, Mutation, Query, Resolver } from '@nestjs/graphql';
import { GqlAuthGuard } from '../auth/gql-auth.guard';
import { CurrentUser } from '../auth/current-user.decorator';
import { User } from '../users/user.entity';
import { Invoice } from './invoice.entity';
import { InvoiceService } from './invoice.service';

@Resolver(() => Invoice)
export class InvoiceResolver {
  constructor(private readonly invoices: InvoiceService) {}

  @UseGuards(GqlAuthGuard)
  @Query(() => [Invoice])
  myInvoices(@CurrentUser() user: User) {
    return this.invoices.findForUser(user.id);
  }

  @Mutation(() => Boolean)
  removeInvoice(@Args('id', { type: () => ID }) id: string) {
    return this.invoices.remove(id);
  }
}
`, 19],
    ],
    good: [
      ['shop/urls.py', `from django.conf import settings
from django.contrib import admin
from django.urls import include, path
from graphene_django.views import GraphQLView

from shop.views import home

urlpatterns = [
    path("", home, name="home"),
    path("admin/", admin.site.urls),
    path("accounts/", include("accounts.urls")),
    path("graphql/", GraphQLView.as_view(graphiql=settings.DEBUG)),
]
`],
      ['config/routes.rb', `Rails.application.routes.draw do
  devise_for :users

  if Rails.env.development?
    mount GraphiQL::Rails::Engine, at: "/graphiql", graphql_path: "/graphql"
  end
  post "/graphql", to: "graphql#execute"

  resources :articles, only: %i[index show]
  root "home#index"
end
`],
      ['src/invoices/invoice.resolver.ts', `import { UseGuards } from '@nestjs/common';
import { Args, ID, Mutation, Query, Resolver } from '@nestjs/graphql';
import { GqlAuthGuard } from '../auth/gql-auth.guard';
import { CurrentUser } from '../auth/current-user.decorator';
import { User } from '../users/user.entity';
import { Invoice } from './invoice.entity';
import { InvoiceService } from './invoice.service';

@UseGuards(GqlAuthGuard)
@Resolver(() => Invoice)
export class InvoiceResolver {
  constructor(private readonly invoices: InvoiceService) {}

  @Query(() => [Invoice])
  myInvoices(@CurrentUser() user: User) {
    return this.invoices.findForUser(user.id);
  }

  @Mutation(() => Boolean)
  removeInvoice(@CurrentUser() user: User, @Args('id', { type: () => ID }) id: string) {
    return this.invoices.removeForUser(user.id, id);
  }
}
`],
      ['src/graphql/resolvers.js', `const { requireAdmin, requireUser } = require('../auth/guards');

const resolvers = {
  Query: {
    me: (_parent, _args, { user }) => user,
    products: (_parent, _args, { db }) => db.product.findMany({ take: 50 }),
  },
  Mutation: {
    updateProfile: async (_parent, { input }, ctx) => {
      const user = requireUser(ctx);
      return ctx.db.user.update({ where: { id: user.id }, data: { name: input.name } });
    },
    deleteUser: async (_parent, { id }, ctx) => {
      requireAdmin(ctx);
      return ctx.db.user.delete({ where: { id } });
    },
  },
};

module.exports = resolvers;
`],
      ['src/main/resources/application-local.properties', `# only used with SPRING_PROFILES_ACTIVE=local on a developer machine
server.address=127.0.0.1
server.port=8080
spring.datasource.url=jdbc:h2:mem:orders
spring.graphql.path=/graphql
spring.graphql.graphiql.enabled=true
logging.level.com.example.orders=DEBUG
`],
      ['api/src/graphql.ts', `import { ApolloServer } from '@apollo/server';
import { ApolloServerPluginLandingPageDisabled } from '@apollo/server/plugin/disabled';
import depthLimit from 'graphql-depth-limit';
import { typeDefs } from './typeDefs';
import { resolvers } from './resolvers';

export function createGraphServer() {
  return new ApolloServer({
    typeDefs,
    resolvers,
    introspection: false,
    csrfPrevention: true,
    plugins: [ApolloServerPluginLandingPageDisabled()],
    validationRules: [depthLimit(8)],
  });
}
`],
    ],
  },
  'colosseum-f-003': {
    bad: [
      ['src/graphql/server.js', `const { ApolloServer } = require('@apollo/server');
const depthLimit = require('graphql-depth-limit');
const typeDefs = require('./typeDefs');
const resolvers = require('./resolvers');

const server = new ApolloServer({
  typeDefs,
  resolvers,
  introspection: false,
  allowBatchedHttpRequests: true,
  validationRules: [depthLimit(8)],
});

module.exports = server;
`, 10],
      ['backend/urls.py', `from django.conf import settings
from django.urls import path
from graphene_django.views import GraphQLView

from backend.schema import schema

urlpatterns = [
    path("graphql/", GraphQLView.as_view(schema=schema, graphiql=settings.DEBUG)),
    path("graphql/batch/", GraphQLView.as_view(schema=schema, batch=True)),
]
`, 9],
      ['src/yoga.ts', `import { createServer } from 'node:http';
import { createYoga } from 'graphql-yoga';
import { useDepthLimit } from '@envelop/depth-limit';
import { schema } from './schema';
import { createContext } from './context';

const yoga = createYoga({
  schema,
  context: createContext,
  graphiql: false,
  batching: { limit: 500 },
  plugins: [useDepthLimit({ maxDepth: 8 })],
});

createServer(yoga).listen(4000);
`, 11],
      ['app/controllers/graphql_controller.rb', `class GraphqlController < ApplicationController
  def execute
    if params[:_json]
      queries = params[:_json].map do |entry|
        { query: entry[:query], variables: entry[:variables].to_h, context: graphql_context }
      end
      render json: ShopSchema.multiplex(queries)
    else
      render json: ShopSchema.execute(params[:query], variables: params[:variables].to_h, context: graphql_context)
    end
  end

  private

  def graphql_context
    { current_user: current_user }
  end
end
`, 7],
      ['src/plugins/graphql.ts', `import fp from 'fastify-plugin';
import mercurius from 'mercurius';
import { schema } from '../graphql/schema';
import { resolvers } from '../graphql/resolvers';

export default fp(async (app) => {
  await app.register(mercurius, {
    schema,
    resolvers,
    graphiql: false,
    queryDepth: 8,
    allowBatchedQueries: true,
    context: (request) => ({ user: request.user }),
  });
});
`, 12],
      ['src/graphql/auth.resolvers.js', `const bcrypt = require('bcrypt');
const { GraphQLError } = require('graphql');
const { createToken } = require('../auth/token');

module.exports = {
  Mutation: {
    login: async (_parent, { email, password }, { db }) => {
      const user = await db.user.findUnique({ where: { email } });
      if (!user || !(await bcrypt.compare(password, user.passwordHash))) {
        throw new GraphQLError('Wrong email or password');
      }
      return { token: createToken(user), user };
    },
  },
};
`, 7],
      ['config/graphql.php', `<?php

return [
    'route' => [
        'prefix' => 'graphql',
        'controller' => Rebing\\GraphQL\\GraphQLController::class . '@query',
        'middleware' => ['api'],
    ],

    'default_schema' => 'default',

    'batching' => [
        'enable' => true,
    ],

    'security' => [
        'query_max_complexity' => 300,
        'query_max_depth' => 8,
        'disable_introspection' => true,
    ],
];
`, 13],
    ],
    good: [
      ['src/graphql/server.js', `const { ApolloServer } = require('@apollo/server');
const depthLimit = require('graphql-depth-limit');
const typeDefs = require('./typeDefs');
const resolvers = require('./resolvers');

const server = new ApolloServer({
  typeDefs,
  resolvers,
  introspection: false,
  allowBatchedHttpRequests: false,
  validationRules: [depthLimit(8)],
});

module.exports = server;
`],
      ['src/yoga.ts', `import { createServer } from 'node:http';
import { createYoga } from 'graphql-yoga';
import { useDepthLimit } from '@envelop/depth-limit';
import { schema } from './schema';
import { createContext } from './context';

const yoga = createYoga({
  schema,
  context: createContext,
  graphiql: false,
  batching: { limit: 5 },
  plugins: [useDepthLimit({ maxDepth: 8 })],
});

createServer(yoga).listen(4000);
`],
      ['web/src/apollo-client.ts', `import { ApolloClient, InMemoryCache } from '@apollo/client';
import { BatchHttpLink } from '@apollo/client/link/batch-http';

const link = new BatchHttpLink({
  uri: '/graphql',
  batchMax: 5,
  batchInterval: 20,
  credentials: 'same-origin',
});

export const client = new ApolloClient({
  link,
  cache: new InMemoryCache(),
});
`],
      ['src/graphql/loaders.js', `const DataLoader = require('dataloader');

function createLoaders(db) {
  return {
    userById: new DataLoader(async (ids) => {
      const users = await db.user.findMany({ where: { id: { in: [...ids] } } });
      const byId = new Map(users.map((user) => [user.id, user]));
      return ids.map((id) => byId.get(id) ?? null);
    }, { batch: true, maxBatchSize: 100 }),
  };
}

module.exports = { createLoaders };
`],
      ['src/graphql/auth.resolvers.js', `const bcrypt = require('bcrypt');
const { GraphQLError } = require('graphql');
const { RateLimiterRedis } = require('rate-limiter-flexible');
const { redis } = require('../redis');
const { createToken } = require('../auth/token');

const loginLimiter = new RateLimiterRedis({ storeClient: redis, keyPrefix: 'login', points: 5, duration: 900 });

module.exports = {
  Mutation: {
    login: async (_parent, { email, password }, { db, ip }) => {
      await loginLimiter.consume(\`\${ip}:\${email}\`);
      const user = await db.user.findUnique({ where: { email } });
      if (!user || !(await bcrypt.compare(password, user.passwordHash))) {
        throw new GraphQLError('Wrong email or password');
      }
      return { token: createToken(user), user };
    },
  },
};
`],
      ['app/controllers/graphql_controller.rb', `class GraphqlController < ApplicationController
  MAX_BATCH = 5

  def execute
    if params[:_json]
      return head(:bad_request) if params[:_json].size > MAX_BATCH

      queries = params[:_json].map do |entry|
        { query: entry[:query], variables: entry[:variables].to_h, context: graphql_context }
      end
      render json: ShopSchema.multiplex(queries)
    else
      render json: ShopSchema.execute(params[:query], variables: params[:variables].to_h, context: graphql_context)
    end
  end

  private

  def graphql_context
    { current_user: current_user }
  end
end
`],
    ],
  },
  'colosseum-f-004': {
    bad: [
      ['src/graphql/index.ts', `import { ApolloServer } from '@apollo/server';
import depthLimit from 'graphql-depth-limit';
import { typeDefs } from './typeDefs';
import { resolvers } from './resolvers';

export const server = new ApolloServer({
  typeDefs,
  resolvers,
  introspection: false,
  validationRules: [depthLimit(8)],
  includeStacktraceInErrorResponses: true,
});
`, 11],
      ['server/graphql/apollo.js', `const { ApolloServer } = require('@apollo/server');
const depthLimit = require('graphql-depth-limit');
const typeDefs = require('./typeDefs');
const resolvers = require('./resolvers');

const server = new ApolloServer({
  typeDefs,
  resolvers,
  introspection: false,
  validationRules: [depthLimit(100)],
});

module.exports = server;
`, 10],
      ['app/graphql/shop_schema.rb', `class ShopSchema < GraphQL::Schema
  mutation Types::MutationType
  query Types::QueryType

  use GraphQL::Dataloader
  disable_introspection_entry_points if Rails.env.production?

  max_depth 12
  max_complexity 100_000
  default_max_page_size 50

  rescue_from(ActiveRecord::RecordNotFound) do
    raise GraphQL::ExecutionError, "Not found"
  end
end
`, 9],
      ['config/lighthouse.php', `<?php

return [
    'route' => [
        'uri' => '/graphql',
        'name' => 'graphql',
    ],

    'schema_path' => base_path('graphql/schema.graphql'),

    'security' => [
        'max_query_complexity' => 250,
        'max_query_depth' => GraphQL\\Validator\\Rules\\QueryDepth::DISABLED,
        'disable_introspection' => GraphQL\\Validator\\Rules\\DisableIntrospection::ENABLED,
    ],
];
`, 13],
      ['src/main/java/com/example/orders/GraphConfig.java', `package com.example.orders;

import graphql.analysis.MaxQueryDepthInstrumentation;
import graphql.execution.instrumentation.Instrumentation;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

@Configuration
public class GraphConfig {

    @Bean
    public Instrumentation queryDepth() {
        return new MaxQueryDepthInstrumentation(1000);
    }
}
`, 13],
      ['src/Shop.Api/Program.cs', `using Shop.Api.GraphQL;

var builder = WebApplication.CreateBuilder(args);

builder.Services
    .AddGraphQLServer()
    .AddQueryType<Query>()
    .AddMutationType<Mutation>()
    .AddAuthorization()
    .AddMaxExecutionDepthRule(10)
    .ModifyRequestOptions(options => options.IncludeExceptionDetails = true);

var app = builder.Build();

app.UseAuthentication();
app.UseAuthorization();
app.MapGraphQL();
app.Run();
`, 11],
      ['backend/graph.js', `const express = require('express');
const { ApolloServer } = require('@apollo/server');
const { expressMiddleware } = require('@as-integrations/express4');
const typeDefs = require('./typeDefs');
const resolvers = require('./resolvers');
const { contextFor } = require('./context');

async function mountGraph(app) {
  const server = new ApolloServer({ typeDefs, resolvers, introspection: false });
  await server.start();
  app.use('/graphql', express.json(), expressMiddleware(server, { context: contextFor }));
}

module.exports = { mountGraph };
`, 9],
      ['src/yoga.ts', `import { createServer } from 'node:http';
import { createYoga } from 'graphql-yoga';
import { useDepthLimit } from '@envelop/depth-limit';
import { schema } from './schema';

const yoga = createYoga({
  schema,
  graphiql: false,
  maskedErrors: false,
  plugins: [useDepthLimit({ maxDepth: 8 })],
});

createServer(yoga).listen(4000);
`, 9],
    ],
    good: [
      ['src/graphql/index.ts', `import { ApolloServer } from '@apollo/server';
import depthLimit from 'graphql-depth-limit';
import { createComplexityLimitRule } from 'graphql-validation-complexity';
import { typeDefs } from './typeDefs';
import { resolvers } from './resolvers';

export const server = new ApolloServer({
  typeDefs,
  resolvers,
  introspection: false,
  validationRules: [depthLimit(7), createComplexityLimitRule(1000)],
  includeStacktraceInErrorResponses: false,
});
`],
      ['app/graphql/shop_schema.rb', `class ShopSchema < GraphQL::Schema
  mutation Types::MutationType
  query Types::QueryType

  use GraphQL::Dataloader
  disable_introspection_entry_points if Rails.env.production?

  max_depth 12
  max_complexity 300
  default_max_page_size 50
end
`],
      ['src/Shop.Api/Program.cs', `using Shop.Api.GraphQL;

var builder = WebApplication.CreateBuilder(args);

builder.Services
    .AddGraphQLServer()
    .AddQueryType<Query>()
    .AddMutationType<Mutation>()
    .AddAuthorization()
    .AddMaxExecutionDepthRule(10)
    .ModifyRequestOptions(options => options.IncludeExceptionDetails = builder.Environment.IsDevelopment());

var app = builder.Build();

app.UseAuthentication();
app.UseAuthorization();
app.MapGraphQL();
app.Run();
`],
      ['internal/graph/handler.go', `package graph

import (
	"net/http"
	"time"

	"github.com/99designs/gqlgen/graphql/handler"
	"github.com/99designs/gqlgen/graphql/handler/extension"
	"github.com/99designs/gqlgen/graphql/handler/transport"
)

func NewHandler(resolver *Resolver) http.Handler {
	srv := handler.New(NewExecutableSchema(Config{Resolvers: resolver}))
	srv.AddTransport(transport.POST{})
	srv.Use(extension.FixedComplexityLimit(200))
	return http.TimeoutHandler(srv, 10*time.Second, "timeout")
}
`],
      ['web/src/main.tsx', `import React from 'react';
import { createRoot } from 'react-dom/client';
import { ApolloClient, ApolloProvider, InMemoryCache } from '@apollo/client';
import { App } from './App';

const client = new ApolloClient({
  uri: '/graphql',
  cache: new InMemoryCache(),
  credentials: 'same-origin',
});

createRoot(document.getElementById('root')!).render(
  <ApolloProvider client={client}>
    <App />
  </ApolloProvider>,
);
`],
      ['src/main/java/com/example/orders/GraphConfig.java', `package com.example.orders;

import graphql.analysis.MaxQueryComplexityInstrumentation;
import graphql.analysis.MaxQueryDepthInstrumentation;
import graphql.execution.instrumentation.ChainedInstrumentation;
import graphql.execution.instrumentation.Instrumentation;
import java.util.List;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

@Configuration
public class GraphConfig {

    @Bean
    public Instrumentation limits() {
        return new ChainedInstrumentation(List.of(
            new MaxQueryDepthInstrumentation(10),
            new MaxQueryComplexityInstrumentation(200)));
    }
}
`],
    ],
  },
  'colosseum-f-005': {
    bad: [
      ['src/auth/token.js', `const jwt = require('jsonwebtoken');

function createToken(user) {
  return jwt.sign({ sub: user.id, role: user.role }, 'shop-secret', { expiresIn: '1h' });
}

function tokenFromHeader(req) {
  const header = req.headers.authorization || '';
  return header.startsWith('Bearer ') ? header.slice(7) : null;
}

module.exports = { createToken, tokenFromHeader };
`, 4],
      ['app/dependencies.py', `import jwt
from fastapi import Depends, HTTPException
from fastapi.security import OAuth2PasswordBearer

from app.models import User

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="token")


async def current_user(token: str = Depends(oauth2_scheme)) -> User:
    claims = jwt.decode(token, options={"verify_signature": False})
    user = await User.get_or_none(id=claims["sub"])
    if user is None:
        raise HTTPException(status_code=401, detail="Unknown user")
    return user
`, 11],
      ['src/Portal/Program.cs', `using System.Text;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.IdentityModel.Tokens;

var builder = WebApplication.CreateBuilder(args);

builder.Services
    .AddAuthentication(JwtBearerDefaults.AuthenticationScheme)
    .AddJwtBearer(options =>
    {
        options.TokenValidationParameters = new TokenValidationParameters
        {
            ValidIssuer = builder.Configuration["Jwt:Issuer"],
            ValidAudience = builder.Configuration["Jwt:Audience"],
            IssuerSigningKey = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(builder.Configuration["Jwt:Key"]!)),
            ValidateIssuerSigningKey = true,
            ValidateLifetime = false,
        };
    });

var app = builder.Build();
app.UseAuthentication();
app.UseAuthorization();
app.MapControllers();
app.Run();
`, 17],
      ['server/middleware/authenticate.js', `const jwt = require('jsonwebtoken');

module.exports = function authenticate(req, res, next) {
  const token = (req.headers.authorization || '').replace('Bearer ', '');
  if (!token) {
    return res.status(401).json({ error: 'Please sign in' });
  }
  req.user = jwt.decode(token);
  if (!req.user) {
    return res.status(401).json({ error: 'Please sign in' });
  }
  return next();
};
`, 8],
      ['lib/verify-token.js', `const jwt = require('jsonwebtoken');
const { publicKey } = require('./keys');

function verifyToken(token) {
  const { header } = jwt.decode(token, { complete: true });
  return jwt.verify(token, publicKey, {
    algorithms: [header.alg],
    issuer: 'https://login.example.com',
  });
}

module.exports = { verifyToken };
`, 7],
      ['app/services/api_token.rb', `class ApiToken
  def self.issue(user)
    payload = { sub: user.id, exp: 1.hour.from_now.to_i }
    JWT.encode(payload, Rails.application.secret_key_base, "HS256")
  end

  def self.user_from(token)
    payload, = JWT.decode(token, nil, false)
    User.find_by(id: payload["sub"])
  rescue JWT::DecodeError
    nil
  end
end
`, 8],
      ['internal/auth/jwt.go', `package auth

import (
	"time"

	"github.com/golang-jwt/jwt/v5"
)

var jwtKey = []byte("my_secret_key")

type Claims struct {
	Username string \`json:"username"\`
	jwt.RegisteredClaims
}

func NewToken(username string) (string, error) {
	claims := &Claims{
		Username: username,
		RegisteredClaims: jwt.RegisteredClaims{
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(15 * time.Minute)),
		},
	}
	return jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString(jwtKey)
}
`, 9],
      ['gateway/keys.py', `from pathlib import Path

import jwt

KEY_DIR = Path("/etc/gateway/keys")


def read_claims(token: str) -> dict:
    header = jwt.get_unverified_header(token)
    key = (KEY_DIR / f"{header['kid']}.pem").read_text()
    return jwt.decode(token, key, algorithms=["RS256"], audience="gateway")
`, 10],
      ['src/lib/session.ts', `import jwt from 'jsonwebtoken';
import type { User } from './types';

const secret = process.env.SESSION_SECRET!;

export function startSession(user: User): string {
  return jwt.sign({ sub: user.id, plan: user.plan }, secret);
}

export function readSession(token: string) {
  return jwt.verify(token, secret, { algorithms: ['HS256'] });
}
`, 7],
    ],
    good: [
      ['src/auth/token.js', `const jwt = require('jsonwebtoken');

const secret = process.env.JWT_SECRET;
if (!secret || secret.length < 32) {
  throw new Error('JWT_SECRET must be at least 32 characters');
}

function createToken(user) {
  return jwt.sign({ sub: user.id, role: user.role }, secret, { algorithm: 'HS256', expiresIn: '15m' });
}

function verifyToken(token) {
  return jwt.verify(token, secret, { algorithms: ['HS256'] });
}

module.exports = { createToken, verifyToken };
`],
      ['web/src/useSession.ts', `import { useMemo } from 'react';
import { jwtDecode } from 'jwt-decode';

type Claims = { name: string; exp: number };

// Only for showing the name and planning the next refresh; the server checks every call.
export function useSession(token: string | null) {
  return useMemo(() => {
    if (!token) return null;
    const { name, exp } = jwtDecode<Claims>(token);
    return { name, refreshAt: exp * 1000 - 60_000 };
  }, [token]);
}
`],
      ['app/security.py', `import jwt
from jwt import PyJWKClient

from app.config import settings

jwks = PyJWKClient(settings.jwks_url, cache_keys=True)


def read_claims(token: str) -> dict:
    signing_key = jwks.get_signing_key_from_jwt(token)
    return jwt.decode(
        token,
        signing_key.key,
        algorithms=["RS256"],
        audience=settings.audience,
        issuer=settings.issuer,
        options={"require": ["exp", "sub"]},
    )
`],
      ['test/auth.test.js', `const assert = require('node:assert');
const { test } = require('node:test');
const jwt = require('jsonwebtoken');
const { verifyToken } = require('../src/auth/token');

test('a token signed with another key is refused', () => {
  const token = jwt.sign({ sub: 'u1' }, 'some-other-key', { expiresIn: '1m' });
  assert.throws(() => verifyToken(token), /invalid signature/);
});
`],
      ['internal/auth/verify.go', `package auth

import (
	"fmt"
	"os"

	"github.com/golang-jwt/jwt/v5"
)

func Verify(tokenString string) (*jwt.RegisteredClaims, error) {
	claims := &jwt.RegisteredClaims{}
	_, err := jwt.ParseWithClaims(tokenString, claims, func(token *jwt.Token) (any, error) {
		if _, ok := token.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, fmt.Errorf("unexpected method %v", token.Header["alg"])
		}
		return []byte(os.Getenv("JWT_KEY")), nil
	}, jwt.WithExpirationRequired())
	if err != nil {
		return nil, err
	}
	return claims, nil
}
`],
      ['.env.example', `# copy to .env and fill in; make a key with: openssl rand -base64 48
APP_ENV=development
DATABASE_URL=postgres://localhost:5432/shop
JWT_SECRET=
JWT_TTL_MINUTES=15
`],
    ],
  },
  'colosseum-f-006': {
    bad: [
      ['src/main/resources/application.yml', `spring:
  application:
    name: billing
management:
  endpoints:
    web:
      exposure:
        include: "*"
  endpoint:
    health:
      show-details: never
server:
  port: 8080
`, 8],
      ['cmd/web/main.go', `package main

import (
	"log"
	"net/http"
	"net/http/pprof"
	"time"
)

func main() {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("/debug/pprof/", pprof.Index)
	mux.Handle("/", http.FileServer(http.Dir("public")))

	srv := &http.Server{
		Addr:              ":8080",
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
	}
	log.Fatal(srv.ListenAndServe())
}
`, 15],
      ['config/routes.rb', `require "sidekiq/web"

Rails.application.routes.draw do
  devise_for :users

  mount Sidekiq::Web => "/sidekiq"

  namespace :api do
    resources :orders, only: %i[index show create]
  end

  root "home#index"
end
`, 6],
      ['docker-compose.yml', `services:
  proxy:
    image: traefik:v3.1
    command:
      - --providers.docker=true
      - --providers.docker.exposedbydefault=false
      - --api.insecure=true
      - --entrypoints.web.address=:80
    ports:
      - "80:80"
      - "8080:8080"
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock:ro

  web:
    image: registry.example.com/shop/web:1.4.2
    labels:
      - traefik.enable=true
      - traefik.http.routers.web.rule=Host(\`shop.example.com\`)
`, 7],
      ['Dockerfile', `FROM node:22-slim
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --omit=dev
COPY dist ./dist
USER node
EXPOSE 3000 9229
CMD ["node", "--inspect=0.0.0.0:9229", "dist/server.js"]
`, 8],
      ['public/info.php', `<?php
// shows the PHP setup of the web host
phpinfo();
`, 3],
      ['src/app.js', `const express = require('express');
const { requireLogin } = require('./middleware/session');
const accountRoutes = require('./routes/account');
const adminRoutes = require('./routes/admin');
const shopRoutes = require('./routes/shop');

const app = express();

app.use(express.json());
app.use('/', shopRoutes);
app.use('/account', requireLogin, accountRoutes);
app.use('/admin', adminRoutes);

module.exports = app;
`, 12],
      ['src/queues/dashboard.ts', `import { createBullBoard } from '@bull-board/api';
import { BullMQAdapter } from '@bull-board/api/bullMQAdapter';
import { ExpressAdapter } from '@bull-board/express';
import type { Express } from 'express';
import { mailQueue, reportQueue } from './queues';

export function mountDashboard(app: Express) {
  const serverAdapter = new ExpressAdapter();
  serverAdapter.setBasePath('/ops/queues');

  createBullBoard({
    queues: [new BullMQAdapter(mailQueue), new BullMQAdapter(reportQueue)],
    serverAdapter,
  });

  app.use('/ops/queues', serverAdapter.getRouter());
}
`, 16],
      ['nginx/status.conf', `server {
    listen 80;
    server_name www.example.com;

    location / {
        proxy_pass http://127.0.0.1:3000;
        proxy_set_header Host $host;
    }

    location /nginx_status { stub_status; }
}
`, 10],
    ],
    good: [
      ['src/main/resources/application.yml', `spring:
  application:
    name: billing
management:
  server:
    port: 9090
    address: 127.0.0.1
  endpoints:
    web:
      exposure:
        include: health,info
  endpoint:
    health:
      show-details: never
server:
  port: 8080
`],
      ['config/routes.rb', `require "sidekiq/web"

Rails.application.routes.draw do
  devise_for :users

  authenticate :user, ->(user) { user.admin? } do
    mount Sidekiq::Web => "/sidekiq"
  end

  namespace :api do
    resources :orders, only: %i[index show create]
  end

  root "home#index"
end
`],
      ['docker-compose.yml', `services:
  proxy:
    image: traefik:v3.1
    command:
      - --providers.docker=true
      - --providers.docker.exposedbydefault=false
      - --api.insecure=false
      - --api.dashboard=false
      - --entrypoints.websecure.address=:443
    ports:
      - "443:443"

  web:
    image: registry.example.com/shop/web:1.4.2
    labels:
      - traefik.enable=true
      - traefik.http.routers.web.rule=Host(\`shop.example.com\`)
`],
      ['nginx/status.conf', `server {
    listen 80;
    server_name www.example.com;

    location / {
        proxy_pass http://127.0.0.1:3000;
        proxy_set_header Host $host;
    }

    location = /nginx_status {
        stub_status;
        allow 127.0.0.1;
        deny all;
    }
}
`],
      ['src/app.js', `const express = require('express');
const { requireLogin, requireRole } = require('./middleware/session');
const accountRoutes = require('./routes/account');
const adminRoutes = require('./routes/admin');
const shopRoutes = require('./routes/shop');

const app = express();

app.use(express.json());
app.use('/', shopRoutes);
app.use('/account', requireLogin, accountRoutes);
app.use('/admin', requireLogin, requireRole('admin'), adminRoutes);

module.exports = app;
`],
      ['package.json', `{
  "name": "shop-api",
  "version": "1.4.2",
  "private": true,
  "scripts": {
    "start": "node dist/server.js",
    "dev": "node --watch --inspect=127.0.0.1:9229 src/server.js",
    "test": "node --test"
  },
  "dependencies": {
    "express": "^4.21.0"
  }
}
`],
    ],
  },
  'colosseum-f-007': {
    bad: [
      ['src/middleware/require-login.js', `const { readSession } = require('../lib/session');

module.exports = async function requireLogin(req, res, next) {
  if (req.query.debug === '1') return next();

  const session = await readSession(req.cookies.sid);
  if (!session) {
    return res.redirect('/login');
  }
  req.user = session.user;
  return next();
};
`, 4],
      ['includes/header.php', `<?php
session_start();
require __DIR__ . '/db.php';

$user = $_SESSION['user'] ?? null;
$isAdmin = isset($_GET['admin']) && $_GET['admin'] == 1;
?>
<nav>
  <a href="/">Home</a>
  <a href="/orders.php">Orders</a>
  <?php if ($isAdmin): ?>
    <a href="/admin/users.php">Users</a>
  <?php endif; ?>
</nav>
`, 6],
      ['src/routes/profile.js', `const express = require('express');
const User = require('../models/user');
const { requireLogin } = require('../middleware/session');

const router = express.Router();

router.get('/', requireLogin, async (req, res) => {
  res.json(await User.findById(req.user.id).select('name email phone'));
});

router.patch('/', requireLogin, async (req, res) => {
  const user = await User.findByIdAndUpdate(req.user.id, req.body, { new: true });
  res.json({ name: user.name, email: user.email });
});

module.exports = router;
`, 12],
      ['app/Http/Controllers/ProfileController.php', `<?php

namespace App\\Http\\Controllers;

use Illuminate\\Http\\Request;

class ProfileController extends Controller
{
    public function edit(Request $request)
    {
        return view('profile.edit', ['user' => $request->user()]);
    }

    public function update(Request $request)
    {
        $request->user()->update($request->all());

        return redirect()->route('profile.edit')->with('status', 'Saved');
    }
}
`, 16],
      ['api/checkout.js', `const Stripe = require('stripe');
const stripe = new Stripe(process.env.STRIPE_SECRET_KEY);

module.exports = async (req, res) => {
  const intent = await stripe.paymentIntents.create({
    amount: Math.round(req.body.price * 100),
    currency: 'usd',
    metadata: { productId: String(req.body.productId) },
  });
  res.json({ clientSecret: intent.client_secret });
};
`, 6],
      ['app/controllers/accounts_controller.rb', `class AccountsController < ApplicationController
  before_action :authenticate_user!

  def edit
    @account = current_user.account
  end

  def update
    @account = current_user.account
    if @account.update(account_params)
      redirect_to edit_account_path, notice: "Saved"
    else
      render :edit, status: :unprocessable_entity
    end
  end

  private

  def account_params
    params.require(:account).permit!
  end
end
`, 20],
      ['server/auth/register.ts', `import { Router } from 'express';
import bcrypt from 'bcrypt';
import { prisma } from '../db';

export const register = Router();

register.post('/register', async (req, res) => {
  const passwordHash = await bcrypt.hash(req.body.password, 12);
  const user = await prisma.user.create({
    data: {
      email: String(req.body.email).toLowerCase(),
      name: req.body.name,
      passwordHash,
      role: req.body.role ?? 'customer',
    },
  });
  res.status(201).json({ id: user.id });
});
`, 14],
      ['app/views/account.py', `from flask import Blueprint, jsonify, request
from flask_login import current_user, login_required

from app.models import Order

bp = Blueprint("account", __name__)


@bp.get("/account/orders")
@login_required
def orders():
    user_id = request.args.get("user_id", current_user.id)
    rows = Order.query.filter_by(user_id=user_id).order_by(Order.created_at.desc()).limit(50)
    return jsonify([row.to_dict() for row in rows])
`, 12],
    ],
    good: [
      ['src/routes/profile.js', `const express = require('express');
const User = require('../models/user');
const { requireLogin } = require('../middleware/session');

const router = express.Router();

router.patch('/', requireLogin, async (req, res) => {
  const { name, phone } = req.body;
  const user = await User.findByIdAndUpdate(req.user.id, { name, phone }, { new: true, runValidators: true });
  res.json({ name: user.name, phone: user.phone });
});

module.exports = router;
`],
      ['app/controllers/accounts_controller.rb', `class AccountsController < ApplicationController
  before_action :authenticate_user!

  def update
    @account = current_user.account
    if @account.update(account_params)
      redirect_to edit_account_path, notice: "Saved"
    else
      render :edit, status: :unprocessable_entity
    end
  end

  private

  def account_params
    params.require(:account).permit(:name, :phone, :time_zone)
  end
end
`],
      ['app/Http/Controllers/ProfileController.php', `<?php

namespace App\\Http\\Controllers;

use App\\Http\\Requests\\UpdateProfileRequest;

class ProfileController extends Controller
{
    public function update(UpdateProfileRequest $request)
    {
        $request->user()->update($request->validated());

        return redirect()->route('profile.edit')->with('status', 'Saved');
    }
}
`],
      ['api/checkout.js', `const Stripe = require('stripe');
const { products } = require('../lib/catalogue');

const stripe = new Stripe(process.env.STRIPE_SECRET_KEY);

module.exports = async (req, res) => {
  const product = products.get(String(req.body.productId));
  if (!product) {
    return res.status(404).json({ error: 'Unknown product' });
  }
  const intent = await stripe.paymentIntents.create({
    amount: product.priceInCents,
    currency: 'usd',
    metadata: { productId: product.id },
  });
  return res.json({ clientSecret: intent.client_secret });
};
`],
      ['src/routes/admin/users.js', `const express = require('express');
const User = require('../../models/user');
const { requireLogin, requireRole } = require('../../middleware/session');

const router = express.Router();
router.use(requireLogin, requireRole('admin'));

// the list page has a box to show one role only
router.get('/', async (req, res) => {
  const filter = req.query.role ? { role: String(req.query.role) } : {};
  const compact = req.query.compact === '1';
  const users = await User.find(filter).select(compact ? 'name' : 'name email role').limit(100);
  res.json(users);
});

module.exports = router;
`],
    ],
  },
  'colosseum-f-008': {
    bad: [
      ['server/routes/tools.js', `const express = require('express');
const { exec } = require('child_process');

const router = express.Router();

router.get('/ping', (req, res) => {
  exec(\`ping -c 4 \${req.query.host}\`, { timeout: 10000 }, (error, stdout) => {
    if (error) return res.status(500).send('No answer');
    return res.type('text/plain').send(stdout);
  });
});

module.exports = router;
`, 7],
      ['media/convert.py', `import subprocess
from pathlib import Path

OUT = Path("/srv/media/out")


def make_thumbnail(source: str, name: str) -> Path:
    target = OUT / f"{name}.jpg"
    subprocess.run(f"convert {source} -resize 320x240 {target}", shell=True, check=True)
    return target
`, 9],
      ['htdocs/lookup.php', `<?php
$domain = $_POST['domain'] ?? '';
$output = '';

if ($domain !== '') {
    $output = shell_exec("whois " . $domain);
}
?>
<form method="post">
  <input name="domain" value="<?= htmlspecialchars($domain) ?>">
  <button>Look up</button>
</form>
<pre><?= htmlspecialchars((string) $output) ?></pre>
`, 6],
      ['app/controllers/repositories_controller.rb', `class RepositoriesController < ApplicationController
  before_action :authenticate_user!

  def log
    @repository = current_user.repositories.find(params[:id])
    Dir.chdir(@repository.path) do
      @log = \`git log --oneline -n 20 #{params[:branch]}\`
    end
  end
end
`, 7],
      ['internal/tools/dig.go', `package tools

import (
	"net/http"
	"os/exec"
)

func Dig(w http.ResponseWriter, r *http.Request) {
	host := r.URL.Query().Get("host")
	out, err := exec.Command("sh", "-c", "dig +short "+host).CombinedOutput()
	if err != nil {
		http.Error(w, "lookup failed", http.StatusBadGateway)
		return
	}
	w.Header().Set("Content-Type", "text/plain")
	_, _ = w.Write(out)
}
`, 10],
      ['src/main/java/com/example/ops/BackupController.java', `package com.example.ops;

import java.io.IOException;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class BackupController {

    @PostMapping("/ops/backup")
    public String backup(@RequestParam String name) throws IOException, InterruptedException {
        Process process = Runtime.getRuntime().exec("/opt/ops/backup.sh " + name);
        int code = process.waitFor();
        return code == 0 ? "done" : "failed";
    }
}
`, 13],
      ['src/main/kotlin/com/example/net/PingRoute.kt', `package com.example.net

import io.ktor.server.application.call
import io.ktor.server.response.respondText
import io.ktor.server.routing.Route
import io.ktor.server.routing.get

fun Route.pingRoute() {
    get("/ping") {
        val host = call.request.queryParameters["host"] ?: "localhost"
        val process = ProcessBuilder("sh", "-c", "ping -c 3 $host").redirectErrorStream(true).start()
        call.respondText(process.inputStream.bufferedReader().readText())
    }
}
`, 11],
      ['src/Ops.Web/Controllers/NetworkController.cs', `using System.Diagnostics;
using Microsoft.AspNetCore.Mvc;

namespace Ops.Web.Controllers;

[Route("network")]
public class NetworkController : Controller
{
    [HttpGet("trace")]
    public async Task<IActionResult> Trace(string host)
    {
        var info = new ProcessStartInfo("cmd.exe", "/c tracert " + host)
        {
            RedirectStandardOutput = true,
            UseShellExecute = false,
        };
        using var process = Process.Start(info)!;
        return Content(await process.StandardOutput.ReadToEndAsync());
    }
}
`, 12],
      ['src/handlers/render.rs', `use axum::{extract::Query, http::StatusCode};
use serde::Deserialize;
use std::process::Command;

#[derive(Deserialize)]
pub struct Params {
    page: String,
}

pub async fn render(Query(params): Query<Params>) -> Result<String, StatusCode> {
    let output = Command::new("sh")
        .arg("-c")
        .arg(format!("wkhtmltopdf {} out.pdf", params.page))
        .output()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(String::from_utf8_lossy(&output.stderr).into_owned())
}
`, 13],
      ['src/cgi/ping.c', `#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(void)
{
    char command[256];
    const char *query = getenv("QUERY_STRING");
    const char *host = query ? strstr(query, "host=") : NULL;

    printf("Content-Type: text/plain\\r\\n\\r\\n");
    fflush(stdout);
    if (host == NULL)
        return 0;

    snprintf(command, sizeof(command), "ping -c 3 %s", host + 5);
    system(command);
    return 0;
}
`, 17],
      ['lua/lookup.lua', `local args = ngx.req.get_uri_args()
local host = args.host

if not host then
  ngx.status = 400
  ngx.say("host is missing")
  return
end

local handle = io.popen("nslookup " .. host)
local answer = handle:read("*a")
handle:close()

ngx.header.content_type = "text/plain"
ngx.say(answer)
`, 10],
      ['lib/ops_web/controllers/dns_controller.ex', `defmodule OpsWeb.DnsController do
  use OpsWeb, :controller

  def show(conn, %{"host" => host}) do
    {output, 0} = System.cmd("sh", ["-c", "dig +short #{host}"])
    text(conn, output)
  end
end
`, 5],
      ['cgi-bin/finger.pl', `#!/usr/bin/perl
use strict;
use warnings;
use CGI;

my $q = CGI->new;
my $user = $q->param('user') || '';

print $q->header('text/plain');
my $answer = \`finger $user\`;
print $answer;
`, 10],
      ['app/calc.py', `from flask import Blueprint, jsonify, request

bp = Blueprint("calc", __name__)


@bp.post("/calc")
def calc():
    expression = request.get_json()["expression"]
    try:
        result = eval(expression)
    except Exception:
        return jsonify(error="That sum could not be worked out"), 400
    return jsonify(result=result)
`, 10],
    ],
    good: [
      ['server/routes/tools.js', `const express = require('express');
const { execFile } = require('child_process');
const { isIP } = require('net');

const router = express.Router();

router.get('/ping', (req, res) => {
  const host = String(req.query.host || '');
  if (!isIP(host)) return res.status(400).send('Please give an address');

  return execFile('ping', ['-c', '4', host], { timeout: 10000 }, (error, stdout) => {
    if (error) return res.status(500).send('No answer');
    return res.type('text/plain').send(stdout);
  });
});

module.exports = router;
`],
      ['media/convert.py', `import subprocess
from pathlib import Path

OUT = Path("/srv/media/out")


def make_thumbnail(source: Path, name: str) -> Path:
    target = OUT / f"{name}.jpg"
    subprocess.run(["convert", str(source), "-resize", "320x240", str(target)], check=True)
    return target


def clear_cache() -> None:
    subprocess.run("rm -rf /srv/media/cache/*", shell=True, check=False)
`],
      ['htdocs/lookup.php', `<?php
$domain = $_POST['domain'] ?? '';
$output = '';

if (preg_match('/^[a-z0-9.-]{1,253}$/i', $domain)) {
    $output = shell_exec("whois -- " . escapeshellarg($domain));
}
?>
<pre><?= htmlspecialchars((string) $output) ?></pre>
`],
      ['src/release.js', `const { version } = require('../package.json');
const db = require('./db');

function parseVersion(tag) {
  const match = /^v?(\\d+)\\.(\\d+)\\.(\\d+)$/.exec(\`\${tag}\`.trim());
  return match ? match.slice(1).map(Number) : null;
}

function saveRelease(tag, notes) {
  const [major, minor, patch] = parseVersion(tag) ?? parseVersion(version);
  db.prepare('INSERT INTO releases (major, minor, patch, notes) VALUES (?, ?, ?, ?)')
    .run(major, minor, patch, notes);
  db.exec('PRAGMA wal_checkpoint');
}

module.exports = { parseVersion, saveRelease };
`],
      ['src/handlers/render.rs', `use axum::{extract::Query, http::StatusCode};
use serde::Deserialize;
use std::process::Command;

#[derive(Deserialize)]
pub struct Params {
    page: u32,
}

pub async fn render(Query(params): Query<Params>) -> Result<Vec<u8>, StatusCode> {
    let output = Command::new("pdftoppm")
        .arg("-f")
        .arg(params.page.to_string())
        .arg("/srv/docs/manual.pdf")
        .output()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(output.stdout)
}
`],
      ['internal/tools/dig.go', `package tools

import (
	"context"
	"net"
	"net/http"
	"os/exec"
	"time"
)

func Dig(w http.ResponseWriter, r *http.Request) {
	addr := net.ParseIP(r.URL.Query().Get("addr"))
	if addr == nil {
		http.Error(w, "please give an address", http.StatusBadRequest)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "dig", "+short", "-x", addr.String()).Output()
	if err != nil {
		http.Error(w, "lookup failed", http.StatusBadGateway)
		return
	}
	_, _ = w.Write(out)
}
`],
    ],
  },
  'colosseum-f-009': {
    bad: [
      ['htdocs/index.php', `<?php
require __DIR__ . '/lib/config.php';

$page = $_GET['page'] ?? 'home';
$title = ucfirst($page);

include __DIR__ . '/partials/header.php';
include "pages/$page.php";
include __DIR__ . '/partials/footer.php';
`, 8],
      ['docker/php/php.ini', `[PHP]
memory_limit = 256M
upload_max_filesize = 16M
post_max_size = 20M
max_execution_time = 60
display_errors = Off
log_errors = On
allow_url_fopen = On
allow_url_include = On
date.timezone = UTC

[Session]
session.cookie_httponly = 1
session.cookie_secure = 1
`, 9],
      ['src/routes/reports.js', `const path = require('path');
const express = require('express');
const { requireLogin } = require('../middleware/session');

const router = express.Router();
const REPORTS = path.join(__dirname, '../../var/reports');

router.get('/reports/download', requireLogin, (req, res) => {
  res.download(path.join(REPORTS, req.query.file));
});

module.exports = router;
`, 9],
      ['app/documents.py', `import os

from flask import Blueprint, current_app, request, send_file
from flask_login import login_required

bp = Blueprint("documents", __name__, url_prefix="/documents")


@bp.get("/view")
@login_required
def view():
    name = request.args.get("name", "")
    full = os.path.join(current_app.config["DOCUMENT_DIR"], name)
    return send_file(full)
`, 14],
      ['src/main/webapp/WEB-INF/views/account.jsp', `<%@ page contentType="text/html;charset=UTF-8" %>
<%@ taglib prefix="c" uri="http://java.sun.com/jsp/jstl/core" %>
<!DOCTYPE html>
<html>
<head><title>Your account</title></head>
<body>
  <jsp:include page="/WEB-INF/views/menu.jsp" />
  <main>
    <jsp:include page='<%= request.getParameter("section") %>' />
  </main>
</body>
</html>
`, 9],
      ['app/controllers/pages_controller.rb', `class PagesController < ApplicationController
  layout "marketing"

  def show
    render template: "pages/#{params[:id]}"
  end
end
`, 5],
      ['internal/docs/handler.go', `package docs

import (
	"net/http"
	"path/filepath"
)

const docsDir = "/srv/app/docs"

func Show(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	if name == "" {
		http.Error(w, "name is missing", http.StatusBadRequest)
		return
	}
	http.ServeFile(w, r, filepath.Join(docsDir, name))
}
`, 16],
      ['src/Portal/Controllers/InvoicesController.cs', `using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

namespace Portal.Controllers;

[Authorize]
public class InvoicesController : Controller
{
    private readonly IWebHostEnvironment _env;

    public InvoicesController(IWebHostEnvironment env) => _env = env;

    [HttpGet("/invoices/file")]
    public IActionResult Download(string file)
    {
        var path = Path.Combine(_env.ContentRootPath, "Invoices", file);
        return PhysicalFile(path, "application/pdf");
    }
}
`, 17],
      ['reports/runner.py', `import importlib

from flask import Blueprint, request

bp = Blueprint("reports", __name__)


@bp.get("/reports/run")
def run():
    kind = request.args["kind"]
    module = importlib.import_module(f"reports.kinds.{kind}")
    return module.build(request.args)
`, 11],
    ],
    good: [
      ['htdocs/index.php', `<?php
require __DIR__ . '/lib/config.php';

$allowed = ['home', 'about', 'prices', 'contact'];
$page = $_GET['page'] ?? 'home';
if (!in_array($page, $allowed, true)) {
    http_response_code(404);
    $page = 'not-found';
}

include __DIR__ . '/partials/header.php';
include __DIR__ . "/pages/$page.php";
include __DIR__ . '/partials/footer.php';
`],
      ['docker/php/php.ini', `[PHP]
memory_limit = 256M
upload_max_filesize = 16M
post_max_size = 20M
display_errors = Off
log_errors = On
allow_url_fopen = Off
allow_url_include = Off
date.timezone = UTC
`],
      ['app/documents.py', `from flask import Blueprint, current_app, request, send_from_directory
from flask_login import login_required

bp = Blueprint("documents", __name__, url_prefix="/documents")


@bp.get("/view")
@login_required
def view():
    name = request.args.get("name", "")
    return send_from_directory(current_app.config["DOCUMENT_DIR"], name)
`],
      ['src/routes/pages.js', `const express = require('express');

const router = express.Router();
const views = new Map([
  ['about', 'pages/about'],
  ['terms', 'pages/terms'],
  ['privacy', 'pages/privacy'],
]);

router.get('/p/:page', (req, res, next) => {
  const view = views.get(req.params.page);
  if (!view) return next();
  return res.render(view, { title: req.params.page });
});

module.exports = router;
`],
      ['src/Portal/Controllers/InvoicesController.cs', `using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Portal.Data;

namespace Portal.Controllers;

[Authorize]
public class InvoicesController : Controller
{
    private readonly InvoiceStore _store;

    public InvoicesController(InvoiceStore store) => _store = store;

    [HttpGet("/invoices/{id:guid}/file")]
    public async Task<IActionResult> Download(Guid id)
    {
        var invoice = await _store.FindForUserAsync(User, id);
        if (invoice is null) return NotFound();
        return PhysicalFile(_store.PathFor(invoice.Id), "application/pdf");
    }
}
`],
      ['internal/web/static.go', `package web

import (
	"net/http"
	"os"
	"path/filepath"
)

const publicDir = "/srv/app/public"

func Static() http.Handler {
	return http.StripPrefix("/static/", http.FileServer(http.Dir(publicDir)))
}

func Home(w http.ResponseWriter, r *http.Request) {
	page, err := os.ReadFile(filepath.Join(publicDir, "index.html"))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write(page)
}
`],
    ],
  },
  'colosseum-f-010': {
    bad: [
      ['src/components/CommentList.tsx', `import React from 'react';
import type { Comment } from '../types';

type Props = { comments: Comment[] };

export function CommentList({ comments }: Props) {
  return (
    <ul className="comments">
      {comments.map((comment) => (
        <li key={comment.id}>
          <strong>{comment.author}</strong>
          <div dangerouslySetInnerHTML={{ __html: comment.body }} />
        </li>
      ))}
    </ul>
  );
}
`, 12],
      ['htdocs/search.php', `<?php
require __DIR__ . '/lib/db.php';
$results = search_products($_GET['q'] ?? '');
?>
<!DOCTYPE html>
<html lang="en">
<head><title>Search</title></head>
<body>
  <h1>Results for <?= $_GET['q'] ?></h1>
  <ul>
    <?php foreach ($results as $row): ?>
      <li><?= htmlspecialchars($row['name']) ?></li>
    <?php endforeach; ?>
  </ul>
</body>
</html>
`, 9],
      ['server/routes/welcome.js', `const express = require('express');

const router = express.Router();

router.get('/welcome', (req, res) => {
  res.send(\`<h1>Welcome \${req.query.name}</h1><p>Your account is ready.</p>\`);
});

module.exports = router;
`, 6],
      ['reviews/templates/reviews/detail.html', `{% extends "base.html" %}
{% load static %}

{% block content %}
<article class="review">
  <h1>{{ review.title }}</h1>
  <p class="meta">by {{ review.author.name }} on {{ review.created_at|date:"j F Y" }}</p>
  <div class="text">{{ review.text|safe }}</div>
</article>
{% endblock %}
`, 8],
      ['resources/views/comments/show.blade.php', `@extends('layouts.app')

@section('content')
  <article class="comment">
    <h2>{{ $comment->user->name }}</h2>
    <time>{{ $comment->created_at->diffForHumans() }}</time>
    <div class="body">{!! $comment->body !!}</div>
  </article>
@endsection
`, 7],
      ['views/profile.ejs', `<%- include('partials/header', { title: user.name }) %>
<main class="profile">
  <h1><%= user.name %></h1>
  <section class="bio">
    <%- user.bio %>
  </section>
</main>
<%- include('partials/footer') %>
`, 5],
      ['public/js/greeting.js', `(function () {
  const params = new URLSearchParams(window.location.search);
  const box = document.getElementById('greeting');
  if (!box) return;

  const name = params.get('name') || 'visitor';
  box.innerHTML = 'Hello <b>' + name + '</b>';
})();
`, 7],
      ['Views/Reviews/Details.cshtml', `@model Shop.Web.Models.ReviewViewModel
@{
    ViewData["Title"] = Model.Title;
}

<article class="review">
    <h1>@Model.Title</h1>
    <p class="text-muted">@Model.AuthorName</p>
    <div>@Html.Raw(Model.Text)</div>
</article>
`, 9],
      ['internal/web/hello.go', `package web

import (
	"fmt"
	"net/http"
)

func Hello(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	fmt.Fprintf(w, "<h1>Hello %s</h1>", name)
}
`, 11],
      ['src/views/ProfileView.vue', `<template>
  <section class="profile">
    <h1>{{ profile.name }}</h1>
    <div class="bio" v-html="profile.bio"></div>
  </section>
</template>

<script setup>
import { onMounted, ref } from 'vue';
import { useRoute } from 'vue-router';
import { api } from '../api';

const route = useRoute();
const profile = ref({});

onMounted(async () => {
  profile.value = await api.get(\`/users/\${encodeURIComponent(route.params.id)}\`);
});
</script>
`, 4],
      ['mailer/render.py', `from jinja2 import Environment, FileSystemLoader

env = Environment(
    loader=FileSystemLoader("templates"),
    autoescape=False,
    trim_blocks=True,
    lstrip_blocks=True,
)


def render_page(name: str, **values) -> str:
    return env.get_template(f"{name}.html").render(**values)
`, 5],
    ],
    good: [
      ['src/components/CommentList.tsx', `import React from 'react';
import DOMPurify from 'dompurify';
import type { Comment } from '../types';

type Props = { comments: Comment[] };

export function CommentList({ comments }: Props) {
  return (
    <ul className="comments">
      {comments.map((comment) => (
        <li key={comment.id}>
          <strong>{comment.author}</strong>
          <div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(comment.body) }} />
        </li>
      ))}
    </ul>
  );
}
`],
      ['htdocs/search.php', `<?php
require __DIR__ . '/lib/db.php';
$q = (string) ($_GET['q'] ?? '');
$results = search_products($q);
?>
<!DOCTYPE html>
<html lang="en">
<head><title>Search</title></head>
<body>
  <h1>Results for <?= htmlspecialchars($q, ENT_QUOTES, 'UTF-8') ?></h1>
  <ul>
    <?php foreach ($results as $row): ?>
      <li><?= htmlspecialchars($row['name']) ?></li>
    <?php endforeach; ?>
  </ul>
</body>
</html>
`],
      ['app/products/[slug]/page.tsx', `import { getProduct } from '@/lib/products';

export default async function ProductPage({ params }: { params: { slug: string } }) {
  const product = await getProduct(params.slug);
  const jsonLd = {
    '@context': 'https://schema.org',
    '@type': 'Product',
    name: product.name,
    description: product.description,
  };
  return (
    <main>
      <script
        type="application/ld+json"
        dangerouslySetInnerHTML={{ __html: JSON.stringify(jsonLd).replace(/</g, '\\\\u003c') }}
      />
      <h1>{product.name}</h1>
      <p>{product.description}</p>
    </main>
  );
}
`],
      ['views/profile.ejs', `<%- include('partials/header', { title: user.name }) %>
<main class="profile">
  <h1><%= user.name %></h1>
  <section class="bio">
    <%= user.bio %>
  </section>
</main>
<%- include('partials/footer') %>
`],
      ['public/js/greeting.js', `(function () {
  const params = new URLSearchParams(window.location.search);
  const box = document.getElementById('greeting');
  const list = document.getElementById('tips');
  if (!box || !list) return;

  box.textContent = \`Hello \${params.get('name') || 'visitor'}\`;
  list.innerHTML = '';
  for (const tip of ['Save often', 'Use a long password']) {
    const item = document.createElement('li');
    item.textContent = tip;
    list.append(item);
  }
})();
`],
      ['resources/views/comments/index.blade.php', `@extends('layouts.app')

@section('content')
  @foreach ($comments as $comment)
    <article class="comment">
      <h2>{{ $comment->user->name }}</h2>
      <div class="body">{{ $comment->body }}</div>
    </article>
  @endforeach
  {!! $comments->links() !!}
@endsection
`],
    ],
  },
  'colosseum-f-011': {
    bad: [
      ['firestore.rules', `rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    match /{document=**} {
      allow read, write: if true;
    }
  }
}
`, 5],
      ['database.rules.json', `{
  "rules": {
    "rooms": {
      ".read": "auth != null",
      ".write": "auth != null",
      "$room": {
        ".validate": "newData.hasChildren(['name'])"
      }
    },
    "profiles": {
      ".read": "auth != null",
      ".write": true
    }
  }
}
`, 12],
      ['customers/views.py', `from rest_framework import viewsets
from rest_framework.permissions import AllowAny

from customers.models import Customer
from customers.serializers import CustomerSerializer


class CustomerViewSet(viewsets.ModelViewSet):
    queryset = Customer.objects.all().order_by("name")
    serializer_class = CustomerSerializer
    permission_classes = [AllowAny]
`, 11],
      ['src/routes/invoices.js', `const express = require('express');
const Invoice = require('../models/invoice');
const { requireLogin } = require('../middleware/session');

const router = express.Router();
router.use(requireLogin);

router.get('/', async (req, res) => {
  res.json(await Invoice.find({ owner: req.user.id }).sort('-createdAt'));
});

router.get('/:id', async (req, res) => {
  const invoice = await Invoice.findById(req.params.id);
  if (!invoice) return res.sendStatus(404);
  return res.json(invoice);
});

module.exports = router;
`, 13],
      ['supabase/migrations/20250114090000_profiles.sql', `create table public.profiles (
  id uuid primary key references auth.users on delete cascade,
  full_name text,
  phone text,
  updated_at timestamptz default now()
);

alter table public.profiles enable row level security;

create policy "Profiles can be changed" on public.profiles for all using (true) with check (true);
`, 10],
      ['app/controllers/posts_controller.rb', `class PostsController < ApplicationController
  skip_before_action :authenticate_user!, only: %i[update destroy]
  before_action :set_post, only: %i[show update destroy]

  def update
    @post.update!(post_params)
    render json: @post
  end

  def destroy
    @post.destroy!
    head :no_content
  end

  private

  def set_post
    @post = Post.find(params[:id])
  end

  def post_params
    params.require(:post).permit(:title, :body)
  end
end
`, 2],
      ['src/Api/Controllers/CustomersController.cs', `using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

namespace Api.Controllers;

[ApiController]
[Authorize]
[Route("api/customers")]
public class CustomersController : ControllerBase
{
    private readonly CustomerStore _store;

    public CustomersController(CustomerStore store) => _store = store;

    [HttpGet]
    public Task<List<Customer>> List() => _store.ListAsync();

    [AllowAnonymous]
    [HttpDelete("{id:int}")]
    public async Task<IActionResult> Delete(int id)
    {
        await _store.DeleteAsync(id);
        return NoContent();
    }
}
`, 18],
      ['src/main/java/com/example/shop/SecurityConfig.java', `package com.example.shop;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpMethod;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.web.SecurityFilterChain;

@Configuration
public class SecurityConfig {

    @Bean
    SecurityFilterChain api(HttpSecurity http) throws Exception {
        return http
            .authorizeHttpRequests(auth -> auth
                .requestMatchers(HttpMethod.GET, "/products/**").permitAll()
                .requestMatchers(HttpMethod.DELETE, "/products/**").permitAll()
                .anyRequest().authenticated())
            .oauth2ResourceServer(oauth2 -> oauth2.jwt(Customizer.withDefaults()))
            .build();
    }
}
`, 18],
      ['orders/views.py', `from django.contrib.auth.decorators import login_required
from django.shortcuts import get_object_or_404, render

from orders.models import Order


@login_required
def order_list(request):
    orders = Order.objects.filter(customer=request.user).order_by("-created_at")
    return render(request, "orders/list.html", {"orders": orders})


@login_required
def order_detail(request, pk):
    order = get_object_or_404(Order, pk=pk)
    return render(request, "orders/detail.html", {"order": order})
`, 15],
    ],
    good: [
      ['firestore.rules', `rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    match /users/{userId} {
      allow read, update, delete: if request.auth != null && request.auth.uid == userId;
      allow create: if request.auth != null;
    }
    match /{document=**} {
      allow read, write: if false;
    }
  }
}
`],
      ['src/routes/invoices.js', `const express = require('express');
const Invoice = require('../models/invoice');
const { requireLogin } = require('../middleware/session');

const router = express.Router();
router.use(requireLogin);

router.get('/:id', async (req, res) => {
  const invoice = await Invoice.findOne({ _id: req.params.id, owner: req.user.id });
  if (!invoice) return res.sendStatus(404);
  return res.json(invoice);
});

module.exports = router;
`],
      ['supabase/migrations/20250114090000_shop.sql', `create table public.products (
  id bigint generated always as identity primary key,
  name text not null,
  price_cents integer not null
);

create table public.profiles (
  id uuid primary key references auth.users on delete cascade,
  full_name text
);

alter table public.products enable row level security;
alter table public.profiles enable row level security;

create policy "Products are shown to everyone" on public.products for select using (true);
create policy "People read their own profile" on public.profiles for select using (auth.uid() = id);
create policy "People change their own profile" on public.profiles for update using (auth.uid() = id) with check (auth.uid() = id);
`],
      ['app/controllers/articles_controller.rb', `class ArticlesController < ApplicationController
  skip_before_action :authenticate_user!, only: %i[index show]

  def index
    @articles = Article.published.order(published_at: :desc).limit(20)
  end

  def show
    @article = Article.published.find(params[:id])
  end

  def update
    @article = current_user.articles.find(params[:id])
    @article.update!(article_params)
    redirect_to @article
  end

  private

  def article_params
    params.require(:article).permit(:title, :body)
  end
end
`],
      ['src/Api/Controllers/SessionController.cs', `using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.RateLimiting;

namespace Api.Controllers;

[ApiController]
[Authorize]
[Route("api/session")]
public class SessionController : ControllerBase
{
    private readonly SignInService _signIn;

    public SessionController(SignInService signIn) => _signIn = signIn;

    [AllowAnonymous]
    [EnableRateLimiting("sign-in")]
    [HttpPost("login")]
    public async Task<IActionResult> Login(LoginRequest request)
    {
        var token = await _signIn.TryAsync(request.Email, request.Password);
        return token is null ? Unauthorized() : Ok(new { token });
    }
}
`],
      ['orders/views.py', `from django.contrib.auth.decorators import login_required
from django.shortcuts import get_object_or_404, render

from orders.models import Order


@login_required
def order_detail(request, pk):
    order = get_object_or_404(Order, pk=pk, customer=request.user)
    return render(request, "orders/detail.html", {"order": order})
`],
    ],
  },
  'colosseum-f-012': {
    bad: [
      ['src/routes/wallet.js', `const express = require('express');
const Wallet = require('../models/wallet');
const { requireLogin } = require('../middleware/session');

const router = express.Router();

router.post('/withdraw', requireLogin, async (req, res) => {
  const amount = Number(req.body.amount);
  if (!(amount > 0)) return res.status(400).json({ error: 'Give an amount' });

  const wallet = await Wallet.findOne({ owner: req.user.id });
  if (wallet.balance < amount) {
    return res.status(402).json({ error: 'Not enough money' });
  }
  wallet.balance -= amount;
  await wallet.save();
  return res.json({ balance: wallet.balance });
});

module.exports = router;
`, 15],
      ['shop/views/coupons.py', `from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.shortcuts import get_object_or_404, redirect
from django.views.decorators.http import require_POST

from shop.models import Coupon


@login_required
@require_POST
def redeem(request):
    coupon = get_object_or_404(Coupon, code=request.POST["code"])
    if coupon.times_used >= coupon.max_uses:
        messages.error(request, "This coupon was already used")
        return redirect("basket")

    coupon.times_used += 1
    coupon.save()
    request.user.basket.apply_discount(coupon.percent)
    return redirect("basket")
`, 17],
      ['src/orders/place-order.ts', `import { prisma } from '../db';
import { OutOfStockError } from './errors';

export async function placeOrder(userId: string, productId: string, quantity: number) {
  const product = await prisma.product.findUniqueOrThrow({ where: { id: productId } });
  if (product.stock < quantity) {
    throw new OutOfStockError(product.name);
  }

  await prisma.product.update({
    where: { id: productId },
    data: { stock: product.stock - quantity },
  });
  return prisma.order.create({ data: { userId, productId, quantity } });
}
`, 12],
      ['app/Http/Controllers/CreditController.php', `<?php

namespace App\\Http\\Controllers;

use App\\Models\\Download;
use Illuminate\\Http\\Request;

class CreditController extends Controller
{
    public function buy(Request $request, Download $download)
    {
        $user = $request->user();

        if ($user->credits < $download->price) {
            return back()->withErrors('You do not have enough credits.');
        }

        $user->credits = $user->credits - $download->price;
        $user->save();
        $user->downloads()->attach($download);

        return redirect()->route('downloads.show', $download);
    }
}
`, 18],
      ['src/main/java/com/example/bank/TransferService.java', `package com.example.bank;

import java.math.BigDecimal;
import org.springframework.stereotype.Service;

@Service
public class TransferService {

    private final AccountRepository accounts;

    public TransferService(AccountRepository accounts) {
        this.accounts = accounts;
    }

    public void withdraw(long accountId, BigDecimal amount) {
        Account account = accounts.findById(accountId).orElseThrow();
        if (account.getBalance().compareTo(amount) < 0) {
            throw new IllegalStateException("Not enough money");
        }
        account.setBalance(account.getBalance().subtract(amount));
        accounts.save(account);
    }
}
`, 20],
      ['server/routes/login.js', `const express = require('express');
const bcrypt = require('bcrypt');
const User = require('../models/user');

const router = express.Router();

router.get('/login', (req, res) => res.render('login'));

router.post('/login', async (req, res) => {
  const user = await User.findOne({ email: String(req.body.email) });
  if (!user || !(await bcrypt.compare(String(req.body.password), user.passwordHash))) {
    return res.status(401).render('login', { error: 'Wrong email or password' });
  }
  req.session.userId = user.id;
  return res.redirect('/account');
});

module.exports = router;
`, 9],
      ['app/api/phone.py', `from fastapi import APIRouter, HTTPException
from pydantic import BaseModel

from app.store import codes, sessions

router = APIRouter(prefix="/phone")


class CodeIn(BaseModel):
    phone: str
    code: str


@router.post("/verify-code")
async def verify_code(body: CodeIn):
    expected = await codes.get(body.phone)
    if expected is None or expected != body.code:
        raise HTTPException(status_code=400, detail="Wrong code")
    await codes.delete(body.phone)
    return {"token": await sessions.create(body.phone)}
`, 14],
      ['app/services/gift_card_payment.rb', `class GiftCardPayment
  class NotEnough < StandardError; end

  def initialize(code)
    @gift_card = GiftCard.find_by!(code: code)
  end

  def charge(amount)
    raise NotEnough if @gift_card.balance < amount

    @gift_card.update!(balance: @gift_card.balance - amount)
    @gift_card.payments.create!(amount: amount)
  end
end
`, 11],
    ],
    good: [
      ['src/routes/wallet.js', `const express = require('express');
const Wallet = require('../models/wallet');
const { requireLogin } = require('../middleware/session');

const router = express.Router();

router.post('/withdraw', requireLogin, async (req, res) => {
  const amount = Number(req.body.amount);
  if (!(amount > 0)) return res.status(400).json({ error: 'Give an amount' });

  const wallet = await Wallet.findOneAndUpdate(
    { owner: req.user.id, balance: { $gte: amount } },
    { $inc: { balance: -amount } },
    { new: true },
  );
  if (!wallet) return res.status(402).json({ error: 'Not enough money' });
  return res.json({ balance: wallet.balance });
});

module.exports = router;
`],
      ['shop/views/coupons.py', `from django.contrib.auth.decorators import login_required
from django.db import transaction
from django.shortcuts import get_object_or_404, redirect
from django.views.decorators.http import require_POST

from shop.models import Coupon


@login_required
@require_POST
@transaction.atomic
def redeem(request):
    coupon = get_object_or_404(Coupon.objects.select_for_update(), code=request.POST["code"])
    if coupon.times_used >= coupon.max_uses:
        return redirect("basket")

    coupon.times_used += 1
    coupon.save()
    request.user.basket.apply_discount(coupon.percent)
    return redirect("basket")
`],
      ['src/orders/place-order.ts', `import { prisma } from '../db';
import { OutOfStockError } from './errors';

export async function placeOrder(userId: string, productId: string, quantity: number) {
  return prisma.$transaction(async (tx) => {
    const { count } = await tx.product.updateMany({
      where: { id: productId, stock: { gte: quantity } },
      data: { stock: { decrement: quantity } },
    });
    if (count === 0) {
      throw new OutOfStockError(productId);
    }
    return tx.order.create({ data: { userId, productId, quantity } });
  });
}
`],
      ['server/routes/login.js', `const express = require('express');
const bcrypt = require('bcrypt');
const rateLimit = require('express-rate-limit');
const User = require('../models/user');

const router = express.Router();
const loginLimiter = rateLimit({ windowMs: 15 * 60 * 1000, max: 10 });

router.post('/login', loginLimiter, async (req, res) => {
  const user = await User.findOne({ email: String(req.body.email) });
  if (!user || !(await bcrypt.compare(String(req.body.password), user.passwordHash))) {
    return res.status(401).render('login', { error: 'Wrong email or password' });
  }
  req.session.userId = user.id;
  return res.redirect('/account');
});

module.exports = router;
`],
      ['src/game/shop.js', `import { player, hud } from './state.js';
import { play } from './sound.js';

const items = [
  { id: 'sword', price: 40 },
  { id: 'shield', price: 25 },
];

export function buy(id) {
  const item = items.find((entry) => entry.id === id);
  if (!item || player.coins < item.price) {
    play('buzz');
    return false;
  }
  player.coins -= item.price;
  player.items.push(item.id);
  hud.draw(player);
  play('coin');
  return true;
}
`],
      ['internal/bank/withdraw.go', `package bank

import (
	"context"
	"database/sql"
	"errors"
)

var ErrNotEnough = errors.New("not enough money")

func Withdraw(ctx context.Context, db *sql.DB, accountID, amount int64) error {
	res, err := db.ExecContext(ctx,
		"UPDATE accounts SET balance = balance - $1 WHERE id = $2 AND balance >= $1", amount, accountID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotEnough
	}
	return nil
}
`],
    ],
  },
  'colosseum-f-013': {
    bad: [
      ['app/greeting.py', `from flask import Flask, render_template_string, request

app = Flask(__name__)


@app.get("/hello")
def hello():
    name = request.args.get("name", "guest")
    return render_template_string(f"<h1>Hello {name}</h1><p>Good to see you.</p>")
`, 9],
      ['server/routes/preview.js', `const ejs = require('ejs');
const express = require('express');
const { requireLogin } = require('../middleware/session');

const router = express.Router();

router.post('/newsletter/preview', requireLogin, (req, res) => {
  const html = ejs.render(req.body.template, { user: req.user, year: new Date().getFullYear() });
  res.type('html').send(html);
});

module.exports = router;
`, 8],
      ['src/Controller/MailPreviewController.php', `<?php

namespace App\\Controller;

use Symfony\\Bundle\\FrameworkBundle\\Controller\\AbstractController;
use Symfony\\Component\\HttpFoundation\\Request;
use Symfony\\Component\\HttpFoundation\\Response;
use Symfony\\Component\\Routing\\Attribute\\Route;
use Twig\\Environment;

class MailPreviewController extends AbstractController
{
    #[Route('/mail/preview', methods: ['POST'])]
    public function preview(Request $request, Environment $twig): Response
    {
        $template = $twig->createTemplate($request->request->get('body'));

        return new Response($template->render(['user' => $this->getUser()]));
    }
}
`, 16],
      ['app/mailers/campaign_mailer.rb', `class CampaignMailer < ApplicationMailer
  def campaign(contact, campaign)
    @contact = contact
    body = ERB.new(campaign.body).result(binding)

    mail(to: contact.email, subject: campaign.subject) do |format|
      format.html { render html: body.html_safe }
    end
  end
end
`, 4],
      ['src/main/java/com/example/mail/MailRenderer.java', `package com.example.mail;

import freemarker.template.Configuration;
import freemarker.template.Template;
import java.io.StringReader;
import java.io.StringWriter;
import java.util.Map;
import org.springframework.stereotype.Component;

@Component
public class MailRenderer {

    private final Configuration configuration;

    public MailRenderer(Configuration configuration) {
        this.configuration = configuration;
    }

    public String render(MailTemplate mail, Map<String, Object> model) throws Exception {
        Template template = new Template(mail.getName(), new StringReader(mail.getBody()), configuration);
        StringWriter out = new StringWriter();
        template.process(model, out);
        return out.toString();
    }
}
`, 20],
      ['internal/web/preview.go', `package web

import (
	"html/template"
	"net/http"
)

func Preview(w http.ResponseWriter, r *http.Request) {
	tmpl, err := template.New("preview").Parse(r.FormValue("body"))
	if err != nil {
		http.Error(w, "the template has a mistake", http.StatusBadRequest)
		return
	}
	_ = tmpl.Execute(w, currentUser(r))
}
`, 9],
      ['src/Mail/LetterService.cs', `using RazorEngine;
using RazorEngine.Templating;

namespace Mail;

public class LetterService
{
    private readonly LetterStore _letters;

    public LetterService(LetterStore letters) => _letters = letters;

    public string Render(int letterId, object model)
    {
        var letter = _letters.Get(letterId);
        return Engine.Razor.RunCompile(letter.Body, "letter-" + letter.Id, null, model);
    }
}
`, 15],
      ['src/routes/preview.rs', `use axum::{response::Html, Form};
use serde::Deserialize;
use tera::{Context, Tera};

#[derive(Deserialize)]
pub struct Preview {
    template: String,
    title: String,
}

pub async fn preview(Form(form): Form<Preview>) -> Html<String> {
    let mut context = Context::new();
    context.insert("title", &form.title);
    let page = Tera::one_off(&form.template, &context, true)
        .unwrap_or_else(|_| "The template has a mistake".to_string());
    Html(page)
}
`, 14],
      ['lib/shop/letters.ex', `defmodule Shop.Letters do
  alias Shop.Repo
  alias Shop.Letters.Letter

  def render(letter_id, assigns) do
    letter = Repo.get!(Letter, letter_id)
    EEx.eval_string(letter.body, assigns: assigns)
  end
end
`, 7],
      ['letters/services.py', `from django.template import Context, Template

from letters.models import Letter


def render_letter(letter_id: int, customer) -> str:
    letter = Letter.objects.get(pk=letter_id)
    template = Template(letter.body)
    return template.render(Context({"customer": customer}))
`, 8],
      ['src/main/kotlin/com/example/rules/RuleEngine.kt', `package com.example.rules

import org.springframework.expression.spel.standard.SpelExpressionParser
import org.springframework.expression.spel.support.StandardEvaluationContext
import org.springframework.stereotype.Component

@Component
class RuleEngine(private val rules: RuleRepository) {

    private val parser = SpelExpressionParser()

    fun matches(ruleId: Long, order: Order): Boolean {
        val rule = rules.findById(ruleId).orElseThrow()
        return parser.parseExpression(rule.condition).getValue(StandardEvaluationContext(order), Boolean::class.java) == true
    }
}
`, 14],
    ],
    good: [
      ['app/greeting.py', `from flask import Flask, render_template, render_template_string, request

app = Flask(__name__)

HELLO = "<h1>Hello {{ name }}</h1><p>Good to see you.</p>"


@app.get("/hello")
def hello():
    return render_template_string(HELLO, name=request.args.get("name", "guest"))


@app.get("/welcome")
def welcome():
    return render_template("welcome.html", name=request.args.get("name", "guest"))
`],
      ['server/mail/templates.js', `const fs = require('fs');
const path = require('path');
const Handlebars = require('handlebars');

const cache = new Map();

function load(name) {
  if (!cache.has(name)) {
    const file = path.join(__dirname, 'views', \`\${path.basename(name)}.hbs\`);
    cache.set(name, Handlebars.compile(fs.readFileSync(file, 'utf8')));
  }
  return cache.get(name);
}

exports.welcome = (user) => load('welcome')({ name: user.name });
exports.receipt = (order) => load('receipt')({ order });
`],
      ['internal/web/pages.go', `package web

import (
	"embed"
	"html/template"
	"net/http"
)

//go:embed templates/*.html
var files embed.FS

const errorPage = \`<h1>{{.Title}}</h1><p>{{.Text}}</p>\`

var (
	pages   = template.Must(template.ParseFS(files, "templates/*.html"))
	problem = template.Must(template.New("problem").Parse(errorPage))
)

func Home(w http.ResponseWriter, r *http.Request) {
	_ = pages.ExecuteTemplate(w, "home.html", map[string]string{"Name": r.FormValue("name")})
}
`],
      ['letters/services.py', `from jinja2.sandbox import SandboxedEnvironment

from letters.models import Letter

env = SandboxedEnvironment(autoescape=True)


def render_letter(letter_id: int, customer) -> str:
    letter = Letter.objects.get(pk=letter_id)
    return env.from_string(letter.body).render(name=customer.name, city=customer.city)
`],
      ['src/main/java/com/example/mail/MailRenderer.java', `package com.example.mail;

import freemarker.template.Configuration;
import freemarker.template.Template;
import java.io.StringWriter;
import java.util.Map;
import org.springframework.stereotype.Component;

@Component
public class MailRenderer {

    private final Configuration configuration;

    public MailRenderer(Configuration configuration) {
        this.configuration = configuration;
    }

    public String welcome(Map<String, Object> model) throws Exception {
        Template template = configuration.getTemplate("mail/welcome.ftlh");
        StringWriter out = new StringWriter();
        template.process(model, out);
        return out.toString();
    }
}
`],
      ['lib/tasks/nginx.rake', `require "erb"

namespace :nginx do
  desc "Writes config/nginx.conf from the template in this repository"
  task config: :environment do
    template = File.read(Rails.root.join("config/nginx.conf.erb"))
    port = ENV.fetch("PORT", "3000")
    File.write(Rails.root.join("config/nginx.conf"), ERB.new(template).result(binding))
  end
end
`],
    ],
  },
  'colosseum-f-014': {
    bad: [
      ['etc/mongod.conf', `storage:
  dbPath: /var/lib/mongodb
systemLog:
  destination: file
  logAppend: true
  path: /var/log/mongodb/mongod.log
net:
  port: 27017
  bindIp: 0.0.0.0
processManagement:
  timeZoneInfo: /usr/share/zoneinfo
`, 9],
      ['config/redis.conf', `# bind 127.0.0.1 -::1
protected-mode no
port 6379
tcp-backlog 511
timeout 0
tcp-keepalive 300
daemonize no
save 3600 1 300 100 60 10000
dir /var/lib/redis
maxmemory 512mb
maxmemory-policy allkeys-lru
`, 2],
      ['docker-compose.yml', `services:
  api:
    build: .
    environment:
      ELASTICSEARCH_URL: http://search:9200
    depends_on:
      - search

  search:
    image: elasticsearch:8.15.2
    environment:
      - discovery.type=single-node
      - ES_JAVA_OPTS=-Xms512m -Xmx512m
      - xpack.security.enabled=false
    ports:
      - "9200:9200"
    volumes:
      - search-data:/usr/share/elasticsearch/data

volumes:
  search-data:
`, 14],
      ['server/routes/login.js', `const express = require('express');
const rateLimit = require('express-rate-limit');
const User = require('../models/user');

const router = express.Router();

router.post('/login', rateLimit({ windowMs: 600000, max: 10 }), async (req, res) => {
  const user = await User.findOne({ email: req.body.email, password: req.body.password });
  if (!user) {
    return res.status(401).json({ error: 'Wrong email or password' });
  }
  req.session.userId = user.id;
  return res.json({ name: user.name });
});

module.exports = router;
`, 8],
      ['src/orders/search.js', `const { orders } = require('../db');

async function searchOrders(req, res) {
  const rows = await orders
    .find({ $where: \`this.customer == '\${req.query.customer}'\` })
    .sort({ createdAt: -1 })
    .limit(50)
    .toArray();
  res.json(rows);
}

module.exports = { searchOrders };
`, 5],
      ['public/reset.php', `<?php
require __DIR__ . '/../vendor/autoload.php';

$client = new MongoDB\\Client(getenv('MONGODB_URI'));
$users = $client->shop->users;

$user = $users->findOne(['email' => $_POST['email'], 'resetToken' => $_POST['token']]);
if ($user === null) {
    http_response_code(400);
    exit('This link is no longer valid.');
}
$_SESSION['reset_user'] = (string) $user['_id'];
header('Location: /new-password.php');
`, 7],
      ['catalogue/api.py', `from flask import Blueprint, jsonify, request

from catalogue.db import mongo

bp = Blueprint("catalogue", __name__)


@bp.post("/products/search")
def search():
    rows = mongo.db.products.find(request.get_json(), {"_id": 0}).limit(100)
    return jsonify(list(rows))
`, 10],
      ['telemetry/store.py', `from cassandra.cluster import Cluster

cluster = Cluster(["cassandra.corp.example"])
session = cluster.connect("telemetry")


def readings(device: str, day: str):
    query = f"SELECT ts, value FROM readings WHERE device = '{device}' AND day = '{day}'"
    return list(session.execute(query))
`, 9],
      ['cassandra/conf/cassandra.yaml', `cluster_name: 'telemetry'
num_tokens: 16
hinted_handoff_enabled: true
authenticator: AllowAllAuthenticator
authorizer: CassandraAuthorizer
role_manager: CassandraRoleManager
partitioner: org.apache.cassandra.dht.Murmur3Partitioner
data_file_directories:
  - /var/lib/cassandra/data
commitlog_directory: /var/lib/cassandra/commitlog
listen_address: 192.0.2.21
rpc_address: 192.0.2.21
native_transport_port: 9042
`, 4],
    ],
    good: [
      ['etc/mongod.conf', `storage:
  dbPath: /var/lib/mongodb
systemLog:
  destination: file
  logAppend: true
  path: /var/log/mongodb/mongod.log
net:
  port: 27017
  bindIp: 127.0.0.1,::1
security:
  authorization: enabled
processManagement:
  timeZoneInfo: /usr/share/zoneinfo
`],
      ['config/redis.conf', `bind 127.0.0.1 -::1
protected-mode yes
port 6379
tcp-backlog 511
timeout 0
aclfile /etc/redis/users.acl
save 3600 1 300 100 60 10000
dir /var/lib/redis
maxmemory 512mb
maxmemory-policy allkeys-lru
`],
      ['docker-compose.yml', `services:
  api:
    build: .
    environment:
      MONGODB_URI: \${MONGODB_URI}
    depends_on:
      - mongo

  mongo:
    image: mongo:7
    environment:
      MONGO_INITDB_ROOT_USERNAME: \${MONGO_USER}
      MONGO_INITDB_ROOT_PASSWORD: \${MONGO_PASSWORD}
    ports:
      - "127.0.0.1:27017:27017"
    volumes:
      - mongo-data:/data/db

volumes:
  mongo-data:
`],
      ['server/routes/login.js', `const bcrypt = require('bcrypt');
const express = require('express');
const rateLimit = require('express-rate-limit');
const User = require('../models/user');

const router = express.Router();

router.post('/login', rateLimit({ windowMs: 600000, max: 10 }), async (req, res) => {
  const user = await User.findOne({ email: String(req.body.email) });
  if (!user || !(await bcrypt.compare(String(req.body.password), user.passwordHash))) {
    return res.status(401).json({ error: 'Wrong email or password' });
  }
  req.session.userId = user.id;
  return res.json({ name: user.name });
});

module.exports = router;
`],
      ['catalogue/api.py', `from flask import Blueprint, jsonify, request

from catalogue.db import mongo

bp = Blueprint("catalogue", __name__)


@bp.post("/products/search")
def search():
    body = request.get_json()
    query = {"category": str(body.get("category", "all")), "price": {"$lte": float(body.get("max", 1000))}}
    rows = mongo.db.products.find(query, {"_id": 0}).limit(100)
    return jsonify(list(rows))
`],
      ['telemetry/store.py', `from cassandra.cluster import Cluster

cluster = Cluster(["cassandra.corp.example"])
session = cluster.connect("telemetry")
by_day = session.prepare("SELECT ts, value FROM readings WHERE device = ? AND day = ?")


def readings(device: str, day: str):
    return list(session.execute(by_day, (device, day)))


def count_devices() -> int:
    return session.execute("SELECT count(*) FROM devices").one()[0]
`],
    ],
  },
  'colosseum-f-015': {
    bad: [
      ['src/main/java/com/example/directory/PeopleSearch.java', `package com.example.directory;

import javax.naming.NamingEnumeration;
import javax.naming.NamingException;
import javax.naming.directory.DirContext;
import javax.naming.directory.SearchControls;
import javax.naming.directory.SearchResult;

public class PeopleSearch {

    private static final String BASE = "ou=people,dc=corp,dc=example";
    private final DirContext context;

    public PeopleSearch(DirContext context) {
        this.context = context;
    }

    public NamingEnumeration<SearchResult> byLogin(String login) throws NamingException {
        SearchControls controls = new SearchControls();
        controls.setSearchScope(SearchControls.SUBTREE_SCOPE);
        return context.search(BASE, "(&(objectClass=person)(uid=" + login + "))", controls);
    }
}
`, 21],
      ['intranet/directory.py', `from flask import Blueprint, jsonify, request
from ldap3 import Connection, Server

from intranet.config import LDAP_PASSWORD, LDAP_URL, LDAP_USER

bp = Blueprint("directory", __name__)


@bp.get("/people")
def people():
    name = request.args.get("name", "")
    with Connection(Server(LDAP_URL), LDAP_USER, LDAP_PASSWORD, auto_bind=True) as conn:
        conn.search("ou=people,dc=corp,dc=example", f"(cn=*{name}*)", attributes=["cn", "mail"])
        return jsonify([entry.entry_attributes_as_dict for entry in conn.entries])
`, 13],
      ['htdocs/phonebook.php', `<?php
$ldap = ldap_connect('ldaps://ldap.corp.example');
ldap_set_option($ldap, LDAP_OPT_PROTOCOL_VERSION, 3);
ldap_bind($ldap, getenv('LDAP_USER'), getenv('LDAP_PASSWORD'));

$rows = [];
if (!empty($_GET['name'])) {
    $found = ldap_search($ldap, 'ou=people,dc=corp,dc=example', '(sn=' . $_GET['name'] . ')', ['cn', 'telephoneNumber']);
    $rows = ldap_get_entries($ldap, $found);
}
?>
<table>
  <?php for ($i = 0; $i < ($rows['count'] ?? 0); $i++): ?>
    <tr><td><?= htmlspecialchars($rows[$i]['cn'][0]) ?></td></tr>
  <?php endfor; ?>
</table>
`, 8],
      ['src/Portal/Services/UserLookup.cs', `using System.DirectoryServices;

namespace Portal.Services;

public class UserLookup
{
    private readonly string _path;

    public UserLookup(IConfiguration configuration) => _path = configuration["Ldap:Path"]!;

    public string? FindMail(string userName)
    {
        using var root = new DirectoryEntry(_path);
        using var searcher = new DirectorySearcher(root);
        searcher.Filter = $"(&(objectClass=user)(sAMAccountName={userName}))";
        searcher.PropertiesToLoad.Add("mail");
        return searcher.FindOne()?.Properties["mail"][0] as string;
    }
}
`, 15],
      ['server/auth/ldap-login.js', `const ldap = require('ldapjs');

function login(username, password) {
  return new Promise((resolve, reject) => {
    const client = ldap.createClient({ url: process.env.LDAP_URL });
    client.on('error', reject);
    if (!password) return resolve(false);
    return client.bind(\`uid=\${username},ou=people,dc=corp,dc=example\`, password, (error) => {
      client.unbind();
      resolve(!error);
    });
  });
}

module.exports = { login };
`, 8],
      ['etc/openldap/slapd.conf', `include /etc/openldap/schema/core.schema
include /etc/openldap/schema/cosine.schema
include /etc/openldap/schema/inetorgperson.schema

pidfile /run/openldap/slapd.pid
argsfile /run/openldap/slapd.args

access to attrs=userPassword
    by self write
    by anonymous auth
    by * read

access to *
    by self write
    by users read

database mdb
suffix "dc=corp,dc=example"
rootdn "cn=admin,dc=corp,dc=example"
directory /var/lib/openldap
index objectClass eq
`, 11],
      ['ldif/acl.ldif', `dn: olcDatabase={1}mdb,cn=config
changetype: modify
replace: olcAccess
olcAccess: {0}to attrs=userPassword by self write by anonymous auth by * none
olcAccess: {1}to dn.subtree="ou=people,dc=corp,dc=example" by * write
olcAccess: {2}to * by users read
`, 5],
      ['htdocs/login.php', `<?php
session_start();

$ldap = ldap_connect('ldaps://dc1.corp.example');
ldap_set_option($ldap, LDAP_OPT_PROTOCOL_VERSION, 3);
ldap_set_option($ldap, LDAP_OPT_REFERRALS, 0);

$user = ldap_escape($_POST['user'] ?? '', '', LDAP_ESCAPE_DN);
if (@ldap_bind($ldap, "$user@corp.example", $_POST['password'])) {
    session_regenerate_id(true);
    $_SESSION['user'] = $user;
    header('Location: /');
    exit;
}
echo 'Wrong name or password.';
`, 9],
    ],
    good: [
      ['internal/directory/search.go', `package directory

import (
	"fmt"

	"github.com/go-ldap/ldap/v3"
)

const base = "ou=people,dc=corp,dc=example"

func Find(conn *ldap.Conn, username string) (*ldap.Entry, error) {
	request := ldap.NewSearchRequest(
		base, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 1, 5, false,
		fmt.Sprintf("(&(objectClass=person)(uid=%s))", ldap.EscapeFilter(username)),
		[]string{"dn", "cn", "mail"}, nil,
	)
	result, err := conn.Search(request)
	if err != nil {
		return nil, err
	}
	if len(result.Entries) != 1 {
		return nil, fmt.Errorf("user not found")
	}
	return result.Entries[0], nil
}
`],
      ['intranet/login.py', `import ldap
from ldap.dn import escape_dn_chars
from ldap.filter import escape_filter_chars

BASE = "ou=people,dc=corp,dc=example"


def check(url: str, username: str, password: str) -> bool:
    if not password:
        return False
    conn = ldap.initialize(url)
    try:
        conn.simple_bind_s(f"uid={escape_dn_chars(username)},{BASE}", password)
        found = conn.search_s(BASE, ldap.SCOPE_SUBTREE, f"(uid={escape_filter_chars(username)})", ["cn"])
    except ldap.INVALID_CREDENTIALS:
        return False
    finally:
        conn.unbind_s()
    return len(found) == 1
`],
      ['etc/openldap/slapd.conf', `include /etc/openldap/schema/core.schema
include /etc/openldap/schema/cosine.schema
include /etc/openldap/schema/inetorgperson.schema

pidfile /run/openldap/slapd.pid
disallow bind_anon
require authc

access to attrs=userPassword
    by self write
    by anonymous auth
    by * none

access to *
    by self write
    by users read
    by * none

database mdb
suffix "dc=corp,dc=example"
`],
      ['src/main/java/com/example/directory/PeopleSearch.java', `package com.example.directory;

import static org.springframework.ldap.query.LdapQueryBuilder.query;

import java.util.List;
import org.springframework.ldap.core.AttributesMapper;
import org.springframework.ldap.core.LdapTemplate;
import org.springframework.stereotype.Repository;

@Repository
public class PeopleSearch {

    private final LdapTemplate ldap;

    public PeopleSearch(LdapTemplate ldap) {
        this.ldap = ldap;
    }

    public List<String> mailOf(String login) {
        return ldap.search(
            query().base("ou=people").where("objectClass").is("person").and("uid").is(login),
            (AttributesMapper<String>) attributes -> (String) attributes.get("mail").get());
    }
}
`],
      ['htdocs/phonebook.php', `<?php
$ldap = ldap_connect('ldaps://ldap.corp.example');
ldap_set_option($ldap, LDAP_OPT_PROTOCOL_VERSION, 3);
ldap_bind($ldap, getenv('LDAP_USER'), getenv('LDAP_PASSWORD'));

$rows = [];
if (!empty($_GET['name'])) {
    $name = ldap_escape($_GET['name'], '', LDAP_ESCAPE_FILTER);
    $found = ldap_search($ldap, 'ou=people,dc=corp,dc=example', "(sn=$name)", ['cn', 'telephoneNumber']);
    $rows = ldap_get_entries($ldap, $found);
}
`],
      ['src/Portal/Services/PrinterList.cs', `using System.DirectoryServices;

namespace Portal.Services;

public class PrinterList
{
    private readonly string _path;

    public PrinterList(IConfiguration configuration) => _path = configuration["Ldap:Path"]!;

    public IEnumerable<string> Names()
    {
        using var root = new DirectoryEntry(_path);
        using var searcher = new DirectorySearcher(root) { Filter = "(objectCategory=printQueue)", PageSize = 500 };
        searcher.PropertiesToLoad.Add("printerName");
        foreach (SearchResult result in searcher.FindAll())
        {
            yield return (string)result.Properties["printerName"][0];
        }
    }
}
`],
    ],
  },
  'colosseum-f-016': {
    bad: [
      ['src/main/java/com/example/orders/OrderReader.java', `package com.example.orders;

import java.io.InputStream;
import javax.xml.parsers.DocumentBuilder;
import javax.xml.parsers.DocumentBuilderFactory;
import org.w3c.dom.Document;

public class OrderReader {

    public Order read(InputStream body) throws Exception {
        DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
        factory.setNamespaceAware(true);
        DocumentBuilder builder = factory.newDocumentBuilder();
        Document document = builder.parse(body);
        return Order.from(document.getDocumentElement());
    }
}
`, 11],
      ['src/Edi/InvoiceImporter.cs', `using System.Xml;

namespace Edi;

public class InvoiceImporter
{
    public Invoice Import(Stream stream)
    {
        var settings = new XmlReaderSettings
        {
            IgnoreWhitespace = true,
            DtdProcessing = DtdProcessing.Parse,
        };
        using var reader = XmlReader.Create(stream, settings);
        var document = new XmlDocument();
        document.Load(reader);
        return Invoice.From(document);
    }
}
`, 12],
      ['importer/feed.py', `from lxml import etree


def read_feed(data: bytes) -> list[dict]:
    parser = etree.XMLParser(resolve_entities=True, load_dtd=True, no_network=False)
    root = etree.fromstring(data, parser)
    return [
        {"title": item.findtext("title"), "link": item.findtext("link")}
        for item in root.iter("item")
    ]
`, 5],
      ['public/api/import.php', `<?php
require __DIR__ . '/../../lib/auth.php';
require_login();

$xml = file_get_contents('php://input');

$document = new DOMDocument();
$document->loadXML($xml, LIBXML_NOENT | LIBXML_DTDLOAD);

$names = [];
foreach ($document->getElementsByTagName('product') as $node) {
    $names[] = $node->getAttribute('name');
}
header('Content-Type: application/json');
echo json_encode($names);
`, 8],
      ['app/services/catalogue_import.rb', `class CatalogueImport
  def initialize(io)
    @document = Nokogiri::XML(io) { |config| config.noent.dtdload }
  end

  def call
    @document.xpath("//product").each do |node|
      Product.upsert({ sku: node["sku"], name: node.at_xpath("name").text }, unique_by: :sku)
    end
  end
end
`, 3],
      ['server/routes/import.js', `const express = require('express');
const libxmljs = require('libxmljs2');
const { requireLogin } = require('../middleware/session');
const { saveProducts } = require('../products');

const router = express.Router();

router.post('/import', requireLogin, express.text({ type: 'application/xml', limit: '1mb' }), async (req, res) => {
  const document = libxmljs.parseXml(req.body, { noent: true });
  const products = document.find('//product').map((node) => ({ sku: node.attr('sku').value() }));
  await saveProducts(products);
  res.json({ count: products.length });
});

module.exports = router;
`, 9],
      ['src/order_reader.c', `#include <libxml/parser.h>
#include <libxml/tree.h>

int read_order(const char *buffer, int length, struct order *order)
{
    xmlDocPtr document;
    xmlNodePtr root;

    document = xmlReadMemory(buffer, length, "order.xml", NULL, XML_PARSE_NOENT | XML_PARSE_DTDLOAD);
    if (document == NULL)
        return -1;

    root = xmlDocGetRootElement(document);
    fill_order(order, root);
    xmlFreeDoc(document);
    return 0;
}
`, 9],
      ['Sources/Feed/FeedReader.swift', `import Foundation

final class FeedReader: NSObject, XMLParserDelegate {
    private var titles: [String] = []
    private var text = ""

    func read(_ data: Data) -> [String] {
        let parser = XMLParser(data: data)
        parser.delegate = self
        parser.shouldResolveExternalEntities = true
        parser.parse()
        return titles
    }

    func parser(_ parser: XMLParser, foundCharacters string: String) {
        text += string
    }
}
`, 10],
      ['lib/Shop/Import.pm', `package Shop::Import;

use strict;
use warnings;
use XML::LibXML;

sub read_products {
    my ($class, $xml) = @_;
    my $parser = XML::LibXML->new(expand_entities => 1, load_ext_dtd => 1);
    my $document = $parser->parse_string($xml);
    return map { $_->getAttribute('name') } $document->findnodes('//product');
}

1;
`, 9],
      ['src/main/kotlin/com/example/feed/FeedParser.kt', `package com.example.feed

import java.io.InputStream
import javax.xml.parsers.SAXParserFactory

class FeedParser(private val handler: FeedHandler) {

    fun parse(stream: InputStream): List<FeedItem> {
        val parser = SAXParserFactory.newInstance().newSAXParser()
        parser.parse(stream, handler)
        return handler.items
    }
}
`, 9],
      ['lib/xslt.php', `<?php

function render_report(string $xml, string $stylesheet): string
{
    $source = new DOMDocument();
    $source->loadXML($xml, LIBXML_NONET);

    $style = new DOMDocument();
    $style->loadXML($stylesheet, LIBXML_NONET);

    $processor = new XSLTProcessor();
    $processor->registerPHPFunctions();
    $processor->importStylesheet($style);
    return $processor->transformToXml($source);
}
`, 12],
    ],
    good: [
      ['src/main/java/com/example/orders/OrderReader.java', `package com.example.orders;

import java.io.InputStream;
import javax.xml.XMLConstants;
import javax.xml.parsers.DocumentBuilderFactory;
import org.w3c.dom.Document;

public class OrderReader {

    public Order read(InputStream body) throws Exception {
        DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
        factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        factory.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);
        factory.setXIncludeAware(false);
        factory.setExpandEntityReferences(false);
        Document document = factory.newDocumentBuilder().parse(body);
        return Order.from(document.getDocumentElement());
    }
}
`],
      ['src/Edi/InvoiceImporter.cs', `using System.Xml;

namespace Edi;

public class InvoiceImporter
{
    public Invoice Import(Stream stream)
    {
        var settings = new XmlReaderSettings
        {
            IgnoreWhitespace = true,
            DtdProcessing = DtdProcessing.Prohibit,
            XmlResolver = null,
        };
        using var reader = XmlReader.Create(stream, settings);
        var document = new XmlDocument { XmlResolver = null };
        document.Load(reader);
        return Invoice.From(document);
    }
}
`],
      ['importer/feed.py', `from defusedxml import ElementTree
from lxml import etree


def read_feed(data: bytes) -> list[dict]:
    root = ElementTree.fromstring(data)
    return [
        {"title": item.findtext("title"), "link": item.findtext("link")}
        for item in root.iter("item")
    ]


def read_catalogue(data: bytes):
    parser = etree.XMLParser(resolve_entities=False, no_network=True)
    return etree.fromstring(data, parser)
`],
      ['public/api/import.php', `<?php
require __DIR__ . '/../../lib/auth.php';
require_login();

$xml = file_get_contents('php://input');
$catalogue = simplexml_load_string($xml, SimpleXMLElement::class, LIBXML_NONET);
if ($catalogue === false) {
    http_response_code(400);
    exit;
}

$names = [];
foreach ($catalogue->product as $product) {
    $names[] = (string) $product['name'];
}
header('Content-Type: application/json');
echo json_encode($names);
`],
      ['app/services/catalogue_import.rb', `class CatalogueImport
  def initialize(io)
    @document = Nokogiri::XML(io) { |config| config.strict.nonet }
  end

  def call
    @document.xpath("//product").each do |node|
      Product.upsert({ sku: node["sku"], name: node.at_xpath("name").text }, unique_by: :sku)
    end
  end
end
`],
      ['src/main/java/com/example/export/SitemapWriter.java', `package com.example.export;

import java.io.OutputStream;
import java.util.List;
import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.parsers.ParserConfigurationException;
import org.w3c.dom.Document;
import org.w3c.dom.Element;

public class SitemapWriter {

    // builds a new document, nothing is read here
    public Document build(List<String> addresses) throws ParserConfigurationException {
        Document document = DocumentBuilderFactory.newInstance().newDocumentBuilder().newDocument();
        Element root = document.createElement("urlset");
        document.appendChild(root);
        for (String address : addresses) {
            Element url = document.createElement("url");
            url.setTextContent(address);
            root.appendChild(url);
        }
        return document;
    }
}
`],
    ],
  },
  'colosseum-f-017': {
    bad: [
      ['src/routes/settings.js', `const express = require('express');
const _ = require('lodash');
const { requireLogin } = require('../middleware/session');
const { saveSettings, settingsFor } = require('../settings');

const router = express.Router();

router.put('/settings', requireLogin, async (req, res) => {
  const settings = await settingsFor(req.user.id);
  _.merge(settings, req.body);
  await saveSettings(req.user.id, settings);
  res.json(settings);
});

module.exports = router;
`, 10],
      ['server/api/preferences.ts', `import { Router } from 'express';
import set from 'lodash/set';
import { loadPreferences, savePreferences } from '../store';

export const preferences = Router();

preferences.patch('/preferences', async (req, res) => {
  const current = await loadPreferences(req.user.id);
  set(current, req.body.path, req.body.value);
  await savePreferences(req.user.id, current);
  res.sendStatus(204);
});
`, 9],
      ['src/utils/deep-merge.js', `const isObject = (value) => value !== null && typeof value === 'object' && !Array.isArray(value);

export function deepMerge(target, source) {
  for (const key in source) {
    target[key] = isObject(source[key]) ? deepMerge(target[key] || {}, source[key]) : source[key];
  }
  return target;
}
`, 5],
      ['src/app.js', `const express = require('express');
const qs = require('qs');
const routes = require('./routes');

const app = express();

app.set('query parser', (text) => qs.parse(text, { allowPrototypes: true, depth: 10 }));
app.use(express.json({ limit: '200kb' }));
app.use('/api', routes);

module.exports = app;
`, 7],
      ['src/server.ts', `import Fastify from 'fastify';
import { routes } from './routes';

const app = Fastify({
  logger: true,
  bodyLimit: 262144,
  onProtoPoisoning: 'ignore',
  onConstructorPoisoning: 'error',
});

app.register(routes, { prefix: '/api' });
app.listen({ port: Number(process.env.PORT ?? 3000), host: '0.0.0.0' });
`, 7],
      ['public/js/widget.js', `(function ($) {
  const defaults = {
    theme: { color: 'blue', dark: false },
    language: 'en',
  };

  $(function () {
    const fromAddress = JSON.parse(decodeURIComponent(location.hash.slice(1) || '{}'));
    const settings = $.extend(true, {}, defaults, fromAddress);
    $('#widget').attr('lang', settings.language).css('color', settings.theme.color);
  });
})(jQuery);
`, 9],
      ['server/routes/draft.js', `const express = require('express');
const { drafts } = require('../store');

const router = express.Router();

router.post('/draft/field', (req, res) => {
  const draft = drafts.get(req.session.draftId);
  const { section, field, value } = req.body;
  draft[section][field] = value;
  res.json({ saved: true });
});

module.exports = router;
`, 9],
    ],
    good: [
      ['src/utils/deep-merge.js', `const BLOCKED = new Set(['__proto__', 'constructor', 'prototype']);
const isObject = (value) => value !== null && typeof value === 'object' && !Array.isArray(value);

export function deepMerge(target, source) {
  for (const key of Object.keys(source)) {
    if (BLOCKED.has(key)) continue;
    if (isObject(source[key])) {
      if (!isObject(target[key])) target[key] = {};
      deepMerge(target[key], source[key]);
    } else {
      target[key] = source[key];
    }
  }
  return target;
}
`],
      ['src/config/index.js', `const _ = require('lodash');
const base = require('./base.json');

const env = process.env.NODE_ENV || 'development';
const overrides = require(\`./\${env === 'production' ? 'production' : 'development'}.json\`);

module.exports = _.merge({}, base, overrides);
`],
      ['src/routes/settings.js', `const express = require('express');
const _ = require('lodash');
const { requireLogin } = require('../middleware/session');
const { saveSettings, settingsFor } = require('../settings');

const router = express.Router();

router.put('/settings', requireLogin, async (req, res) => {
  const current = await settingsFor(req.user.id);
  const city = _.get(req.body, 'address.city', '');
  const next = {
    ...current,
    theme: req.body.theme === 'dark' ? 'dark' : 'light',
    city: String(city).slice(0, 80),
  };
  await saveSettings(req.user.id, next);
  res.json(next);
});

module.exports = router;
`],
      ['src/server.ts', `import Fastify from 'fastify';
import { routes } from './routes';

const app = Fastify({
  logger: true,
  bodyLimit: 262144,
  onProtoPoisoning: 'error',
  onConstructorPoisoning: 'error',
});

app.register(routes, { prefix: '/api' });
app.listen({ port: Number(process.env.PORT ?? 3000), host: '0.0.0.0' });
`],
      ['public/js/slider.js', `(function ($) {
  $.fn.slider = function (options) {
    const settings = $.extend(true, {}, $.fn.slider.defaults, options);

    return this.each(function () {
      const box = $(this).addClass('slider');
      box.css('transition', \`transform \${settings.speed}ms\`);
      if (settings.arrows.show) box.append('<button class="next">Next</button>');
    });
  };

  $.fn.slider.defaults = { speed: 300, arrows: { show: true } };
})(jQuery);
`],
    ],
  },
  'colosseum-f-018': {
    bad: [
      ['server/routes/preview.js', `const express = require('express');
const cheerio = require('cheerio');

const router = express.Router();

router.get('/link-preview', async (req, res) => {
  const response = await fetch(req.query.url, { redirect: 'follow' });
  const $ = cheerio.load(await response.text());
  res.json({
    title: $('title').first().text(),
    image: $('meta[property="og:image"]').attr('content') ?? null,
  });
});

module.exports = router;
`, 7],
      ['avatars/views.py', `import requests
from flask import Blueprint, Response, request

bp = Blueprint("avatars", __name__)


@bp.get("/avatar")
def avatar():
    source = request.args["source"]
    picture = requests.get(source, timeout=5)
    return Response(picture.content, mimetype=picture.headers.get("Content-Type", "image/png"))
`, 10],
      ['htdocs/image.php', `<?php
// small proxy so pictures from partner sites load over https
$url = $_GET['url'] ?? '';
if ($url === '') {
    http_response_code(400);
    exit;
}

header('Content-Type: image/jpeg');
header('Cache-Control: public, max-age=86400');
echo file_get_contents($url);
`, 11],
      ['terraform/web.tf', `resource "aws_instance" "web" {
  ami                    = data.aws_ami.ubuntu.id
  instance_type          = "t3.small"
  subnet_id              = aws_subnet.private.id
  vpc_security_group_ids = [aws_security_group.web.id]
  iam_instance_profile   = aws_iam_instance_profile.web.name

  metadata_options {
    http_endpoint = "enabled"
    http_tokens   = "optional"
  }

  root_block_device {
    encrypted = true
  }

  tags = {
    Name = "web"
  }
}
`, 10],
      ['src/webhooks/deliver.ts', `import axios from 'axios';
import { prisma } from '../db';
import { sign } from './sign';

export async function deliver(event: string, payload: unknown) {
  const hooks = await prisma.webhook.findMany({ where: { event, active: true } });
  const body = JSON.stringify({ event, payload });

  for (const hook of hooks) {
    await axios.post(hook.url, body, {
      timeout: 5000,
      headers: { 'content-type': 'application/json', 'x-signature': sign(body, hook.secret) },
    });
  }
}
`, 10],
      ['server/pdf.js', `const express = require('express');
const puppeteer = require('puppeteer');
const { requireLogin } = require('./session');

const router = express.Router();

router.post('/pdf', requireLogin, async (req, res) => {
  const browser = await puppeteer.launch();
  try {
    const page = await browser.newPage();
    await page.goto(req.body.url, { waitUntil: 'networkidle0', timeout: 20000 });
    res.type('application/pdf').send(await page.pdf({ format: 'A4' }));
  } finally {
    await browser.close();
  }
});

module.exports = router;
`, 11],
      ['nginx/fetch.conf', `server {
    listen 443 ssl;
    server_name assets.example.com;
    resolver 192.0.2.53;

    ssl_certificate     /etc/nginx/tls/assets.crt;
    ssl_certificate_key /etc/nginx/tls/assets.key;

    location /fetch/ {
        proxy_set_header Host $arg_host;
        proxy_pass https://$arg_host$arg_path;
    }
}
`, 11],
      ['internal/feeds/import.go', `package feeds

import (
	"encoding/xml"
	"net/http"
)

func Import(w http.ResponseWriter, r *http.Request) {
	resp, err := http.Get(r.FormValue("feed"))
	if err != nil {
		http.Error(w, "could not read the feed", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	var feed Feed
	if err := xml.NewDecoder(resp.Body).Decode(&feed); err != nil {
		http.Error(w, "this is not a feed", http.StatusBadRequest)
		return
	}
	store.Save(r.Context(), feed)
}
`, 9],
      ['src/main/java/com/example/media/ImportController.java', `package com.example.media;

import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.client.RestTemplate;

@RestController
public class ImportController {

    private final RestTemplate http;
    private final MediaStore store;

    public ImportController(RestTemplate http, MediaStore store) {
        this.http = http;
        this.store = store;
    }

    @PostMapping("/media/import")
    public String importFrom(@RequestParam String url) {
        byte[] file = http.getForObject(url, byte[].class);
        return store.save(file);
    }
}
`, 21],
      ['app/controllers/avatars_controller.rb', `require "open-uri"

class AvatarsController < ApplicationController
  before_action :authenticate_user!

  def create
    file = URI.open(params[:avatar_url])
    current_user.avatar.attach(io: file, filename: "avatar.jpg")
    redirect_to profile_path, notice: "Picture saved"
  end
end
`, 7],
    ],
    good: [
      ['server/routes/weather.js', `const express = require('express');

const router = express.Router();
const BASE = 'https://weather.example.com/v1/cities';

router.get('/weather/:city', async (req, res) => {
  const response = await fetch(\`\${BASE}/\${encodeURIComponent(req.params.city)}/today\`, {
    headers: { authorization: \`Bearer \${process.env.WEATHER_TOKEN}\` },
  });
  if (!response.ok) return res.sendStatus(502);
  return res.json(await response.json());
});

module.exports = router;
`],
      ['server/routes/preview.js', `const express = require('express');

const router = express.Router();
const ALLOWED_HOSTS = new Set(['blog.example.com', 'docs.example.com']);

router.get('/link-preview', async (req, res) => {
  let target;
  try {
    target = new URL(String(req.query.url));
  } catch {
    return res.status(400).json({ error: 'Not an address' });
  }
  if (target.protocol !== 'https:' || !ALLOWED_HOSTS.has(target.hostname)) {
    return res.status(400).json({ error: 'This site is not on the list' });
  }
  const response = await fetch(target, { redirect: 'error' });
  return res.type('html').send(await response.text());
});

module.exports = router;
`],
      ['terraform/web.tf', `resource "aws_instance" "web" {
  ami                    = data.aws_ami.ubuntu.id
  instance_type          = "t3.small"
  subnet_id              = aws_subnet.private.id
  vpc_security_group_ids = [aws_security_group.web.id]
  iam_instance_profile   = aws_iam_instance_profile.web.name

  metadata_options {
    http_endpoint               = "enabled"
    http_tokens                 = "required"
    http_put_response_hop_limit = 1
  }

  root_block_device {
    encrypted = true
  }
}
`],
      ['jobs/exchange_rates.py', `import requests
from django.conf import settings
from django.core.management.base import BaseCommand

from rates.models import Rate


class Command(BaseCommand):
    help = "Reads today's exchange rates"

    def handle(self, *args, **options):
        response = requests.get(settings.RATES_URL, timeout=10)
        response.raise_for_status()
        for code, value in response.json()["rates"].items():
            Rate.objects.update_or_create(code=code, defaults={"value": value})
        self.stdout.write("Rates are up to date")
`],
      ['web/src/hooks/useFetch.ts', `import { useEffect, useState } from 'react';

export function useFetch<T>(url: string) {
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState<Error | null>(null);

  useEffect(() => {
    const controller = new AbortController();
    fetch(url, { signal: controller.signal, credentials: 'same-origin' })
      .then((response) => response.json())
      .then(setData)
      .catch((reason) => {
        if (reason.name !== 'AbortError') setError(reason);
      });
    return () => controller.abort();
  }, [url]);

  return { data, error };
}
`],
      ['nginx/app.conf', `upstream app {
    server 127.0.0.1:3000;
    keepalive 16;
}

server {
    listen 443 ssl;
    server_name app.example.com;

    ssl_certificate     /etc/nginx/tls/app.crt;
    ssl_certificate_key /etc/nginx/tls/app.key;

    location / {
        proxy_pass http://app;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_http_version 1.1;
        proxy_set_header Connection "";
    }
}
`],
    ],
  },
  'colosseum-f-019': {
    bad: [
      ['src/server.js', `const http = require('node:http');
const app = require('./app');

const port = Number(process.env.PORT) || 3000;

// an older till sends headers with odd characters
const server = http.createServer({ insecureHTTPParser: true, keepAliveTimeout: 65000 }, app);

server.listen(port, () => {
  console.log(\`listening on \${port}\`);
});
`, 7],
      ['haproxy/haproxy.cfg', `global
    log /dev/log local0
    maxconn 4096
    user haproxy
    group haproxy

defaults
    mode http
    log global
    option httplog
    timeout connect 5s
    timeout client 30s
    timeout server 30s

frontend web
    bind :443 ssl crt /etc/haproxy/certs/
    option accept-invalid-http-request
    default_backend app

backend app
    server app1 192.0.2.11:8080 check
    server app2 192.0.2.12:8080 check
`, 17],
      ['conf/httpd.conf', `ServerRoot "/usr/local/apache2"
ServerName www.example.com
Listen 80

LoadModule mpm_event_module modules/mod_mpm_event.so
LoadModule proxy_module modules/mod_proxy.so
LoadModule proxy_http_module modules/mod_proxy_http.so

ServerTokens Prod
HttpProtocolOptions Unsafe LenientMethods Allow0.9

ProxyPass "/" "http://127.0.0.1:8080/"
ProxyPassReverse "/" "http://127.0.0.1:8080/"
`, 10],
      ['terraform/alb.tf', `resource "aws_lb" "public" {
  name               = "public-web"
  internal           = false
  load_balancer_type = "application"
  security_groups    = [aws_security_group.lb.id]
  subnets            = aws_subnet.public[*].id

  enable_deletion_protection = true
  drop_invalid_header_fields = true
  desync_mitigation_mode     = "monitor"

  access_logs {
    bucket  = aws_s3_bucket.logs.id
    enabled = true
  }
}
`, 10],
      ['nginx/redirect.conf', `server {
    listen 80;
    server_name shop.example.com;

    location /.well-known/acme-challenge/ {
        root /var/www/acme;
    }

    location / {
        return 301 https://$host$uri;
    }
}
`, 10],
      ['deploy/gunicorn.conf.py', `import multiprocessing

bind = "0.0.0.0:8000"
workers = multiprocessing.cpu_count() * 2 + 1
worker_class = "gthread"
threads = 4
timeout = 30
accesslog = "-"
errorlog = "-"

# the old terminals send both headers
tolerate_dangerous_framing = True
`, 12],
      ['probes/http_check.py', `import socket


def status_line(host: str, path: str, port: int = 80) -> str:
    request = f"GET {path} HTTP/1.1\\r\\nHost: {host}\\r\\nConnection: close\\r\\n\\r\\n"
    with socket.create_connection((host, port), timeout=5) as conn:
        conn.sendall(request.encode("latin-1"))
        answer = conn.recv(1024)
    return answer.split(b"\\r\\n", 1)[0].decode("latin-1")
`, 5],
      ['package.json', `{
  "name": "till-gateway",
  "version": "2.3.0",
  "private": true,
  "scripts": {
    "build": "tsc -p tsconfig.json",
    "start": "node --insecure-http-parser dist/server.js",
    "test": "node --test"
  },
  "engines": {
    "node": ">=20"
  }
}
`, 7],
    ],
    good: [
      ['src/server.js', `const http = require('node:http');
const app = require('./app');

const port = Number(process.env.PORT) || 3000;

const server = http.createServer({ insecureHTTPParser: false, keepAliveTimeout: 65000 }, app);
server.headersTimeout = 66000;

server.listen(port, () => {
  console.log(\`listening on \${port}\`);
});
`],
      ['haproxy/haproxy.cfg', `global
    log /dev/log local0
    maxconn 4096
    user haproxy
    group haproxy

defaults
    mode http
    log global
    option httplog
    option http-restrict-req-hdr-names reject
    timeout connect 5s
    timeout client 30s
    timeout server 30s
    timeout http-request 10s

frontend web
    bind :443 ssl crt /etc/haproxy/certs/
    default_backend app

backend app
    server app1 192.0.2.11:8080 check
`],
      ['conf/httpd.conf', `ServerRoot "/usr/local/apache2"
ServerName www.example.com
Listen 80

LoadModule mpm_event_module modules/mod_mpm_event.so
LoadModule proxy_module modules/mod_proxy.so
LoadModule proxy_http_module modules/mod_proxy_http.so

ServerTokens Prod
HttpProtocolOptions Strict LenientMethods Require1.0

ProxyPass "/" "http://127.0.0.1:8080/"
ProxyPassReverse "/" "http://127.0.0.1:8080/"
`],
      ['nginx/site.conf', `server {
    listen 80;
    server_name shop.example.com;
    return 301 https://$host$request_uri;
}

server {
    listen 443 ssl;
    server_name shop.example.com;
    root /var/www/shop/public;

    ssl_certificate     /etc/nginx/tls/shop.crt;
    ssl_certificate_key /etc/nginx/tls/shop.key;

    location / {
        try_files $uri $uri/ /index.html;
    }
}
`],
      ['terraform/alb.tf', `resource "aws_lb" "public" {
  name               = "public-web"
  internal           = false
  load_balancer_type = "application"
  security_groups    = [aws_security_group.lb.id]
  subnets            = aws_subnet.public[*].id

  enable_deletion_protection = true
  drop_invalid_header_fields = true
  desync_mitigation_mode     = "strictest"
}
`],
      ['src/lib/cache-stats.js', `const net = require('node:net');

// asks the cache on this machine how many entries it holds
function cacheStats({ host = '127.0.0.1', port = 11211 } = {}) {
  return new Promise((resolve, reject) => {
    const socket = net.connect(port, host, () => socket.write('stats\\r\\nquit\\r\\n'));
    let text = '';
    socket.setEncoding('latin1');
    socket.on('data', (part) => { text += part; });
    socket.on('error', reject);
    socket.on('end', () => {
      const line = text.split('\\r\\n').find((entry) => entry.startsWith('STAT curr_items '));
      resolve(Number(line?.split(' ')[2] ?? 0));
    });
  });
}

module.exports = { cacheStats };
`],
      ['src/lib/upstream.js', `const https = require('node:https');

const agent = new https.Agent({ keepAlive: true, maxSockets: 20 });

function readOrder(id) {
  return new Promise((resolve, reject) => {
    const request = https.request({
      agent,
      host: 'orders.example.com',
      method: 'GET',
      path: \`/v1/orders/\${encodeURIComponent(id)}\`,
      headers: { accept: 'application/json' },
    }, (response) => {
      const parts = [];
      response.on('data', (part) => parts.push(part));
      response.on('end', () => resolve(JSON.parse(Buffer.concat(parts).toString('utf8'))));
    });
    request.on('error', reject);
    request.end();
  });
}

module.exports = { readOrder };
`],
    ],
  },
  'colosseum-f-020': {
    bad: [
      ['saml/settings.json', `{
  "strict": false,
  "debug": false,
  "sp": {
    "entityId": "https://app.example.com/saml/metadata",
    "assertionConsumerService": {
      "url": "https://app.example.com/saml/acs",
      "binding": "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST"
    },
    "NameIDFormat": "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress"
  },
  "idp": {
    "entityId": "https://idp.example.com/metadata",
    "singleSignOnService": {
      "url": "https://idp.example.com/sso",
      "binding": "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect"
    },
    "x509cert": "<certificate of the identity provider>"
  }
}
`, 2],
      ['src/auth/saml.ts', `import passport from 'passport';
import { Strategy as SamlStrategy, ValidateInResponseTo } from '@node-saml/passport-saml';
import { findOrCreateUser } from '../users';

passport.use(
  new SamlStrategy(
    {
      callbackUrl: 'https://app.example.com/auth/saml/callback',
      entryPoint: process.env.SAML_ENTRY_POINT!,
      issuer: 'https://app.example.com',
      idpCert: process.env.SAML_IDP_CERT!,
      wantAssertionsSigned: true,
      validateInResponseTo: ValidateInResponseTo.never,
      acceptedClockSkewMs: 5000,
    },
    async (profile, done) => done(null, await findOrCreateUser(profile!.nameID)),
    async (profile, done) => done(null, await findOrCreateUser(profile!.nameID)),
  ),
);
`, 13],
      ['sso/saml_config.py', `from saml2 import BINDING_HTTP_POST

BASE = "https://portal.example.com"

CONFIG = {
    "entityid": f"{BASE}/saml2/metadata/",
    "service": {
        "sp": {
            "name": "Portal",
            "endpoints": {
                "assertion_consumer_service": [(f"{BASE}/saml2/acs/", BINDING_HTTP_POST)],
            },
            "allow_unsolicited": True,
            "authn_requests_signed": True,
            "want_assertions_signed": True,
            "want_response_signed": True,
        },
    },
    "metadata": {"local": ["/etc/portal/idp-metadata.xml"]},
    "key_file": "/etc/portal/sp.key",
    "cert_file": "/etc/portal/sp.crt",
}
`, 13],
      ['src/Portal/Startup/SamlSetup.cs', `using Sustainsys.Saml2;
using Sustainsys.Saml2.AspNetCore2;
using Sustainsys.Saml2.Metadata;

namespace Portal.Startup;

public static class SamlSetup
{
    public static void Configure(Saml2Options options, IConfiguration configuration)
    {
        options.SPOptions.EntityId = new EntityId("https://portal.example.com/Saml2");
        options.IdentityProviders.Add(new IdentityProvider(
            new EntityId(configuration["Saml:IdpEntityId"]), options.SPOptions)
        {
            MetadataLocation = configuration["Saml:IdpMetadata"],
            LoadMetadata = true,
            AllowUnsolicitedAuthnResponse = true,
        });
    }
}
`, 17],
      ['internal/sso/provider.go', `package sso

import (
	saml2 "github.com/russellhaering/gosaml2"
	dsig "github.com/russellhaering/goxmldsig"
)

func NewProvider(cfg Config, store dsig.X509CertificateStore) *saml2.SAMLServiceProvider {
	return &saml2.SAMLServiceProvider{
		IdentityProviderSSOURL:      cfg.IdpURL,
		IdentityProviderIssuer:      cfg.IdpIssuer,
		ServiceProviderIssuer:       "https://app.example.com",
		AssertionConsumerServiceURL: "https://app.example.com/saml/acs",
		AudienceURI:                 "https://app.example.com",
		IDPCertificateStore:         store,
		SkipSignatureValidation:     true,
	}
}
`, 16],
      ['server/routes/sso.js', `const express = require('express');
const { signIn } = require('../session');

const router = express.Router();

router.post('/sso/acs', express.urlencoded({ extended: false }), async (req, res) => {
  const xml = Buffer.from(req.body.SAMLResponse, 'base64').toString('utf8');
  const email = xml.match(/<(?:saml2?:)?NameID[^>]*>([^<]+)</)[1];
  await signIn(req, email);
  res.redirect('/');
});

module.exports = router;
`, 8],
      ['src/main/java/com/example/sso/ResponseReader.java', `package com.example.sso;

import org.w3c.dom.Document;
import org.w3c.dom.Element;

public class ResponseReader {

    private static final String SAML = "urn:oasis:names:tc:SAML:2.0:assertion";

    private final SignatureChecker signatures;

    public ResponseReader(SignatureChecker signatures) {
        this.signatures = signatures;
    }

    public String nameId(Document response) {
        signatures.check(response);
        Element assertion = (Element) response.getElementsByTagNameNS(SAML, "Assertion").item(0);
        return assertion.getElementsByTagNameNS(SAML, "NameID").item(0).getTextContent();
    }
}
`, 18],
      ['app/controllers/saml_controller.rb', `class SamlController < ApplicationController
  skip_before_action :verify_authenticity_token, only: :consume

  def consume
    response = OneLogin::RubySaml::Response.new(params[:SAMLResponse], settings: saml_settings, skip_conditions: true)

    if response.is_valid?
      session[:user_id] = User.find_by!(email: response.nameid).id
      redirect_to root_path
    else
      redirect_to login_path, alert: "Sign-in failed"
    end
  end
end
`, 5],
    ],
    good: [
      ['saml/settings.json', `{
  "strict": true,
  "debug": false,
  "sp": {
    "entityId": "https://app.example.com/saml/metadata",
    "assertionConsumerService": {
      "url": "https://app.example.com/saml/acs",
      "binding": "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST"
    }
  },
  "security": {
    "wantMessagesSigned": true,
    "wantAssertionsSigned": true,
    "rejectUnsolicitedResponsesWithInResponseTo": true,
    "signatureAlgorithm": "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"
  }
}
`],
      ['src/auth/saml.ts', `import passport from 'passport';
import { Strategy as SamlStrategy, ValidateInResponseTo } from '@node-saml/passport-saml';
import { findOrCreateUser } from '../users';

passport.use(
  new SamlStrategy(
    {
      callbackUrl: 'https://app.example.com/auth/saml/callback',
      entryPoint: process.env.SAML_ENTRY_POINT!,
      issuer: 'https://app.example.com',
      audience: 'https://app.example.com',
      idpCert: process.env.SAML_IDP_CERT!,
      wantAssertionsSigned: true,
      wantAuthnResponseSigned: true,
      validateInResponseTo: ValidateInResponseTo.always,
    },
    async (profile, done) => done(null, await findOrCreateUser(profile!.nameID)),
    async (profile, done) => done(null, await findOrCreateUser(profile!.nameID)),
  ),
);
`],
      ['tsconfig.json', `{
  "compilerOptions": {
    "target": "ES2022",
    "module": "NodeNext",
    "moduleResolution": "NodeNext",
    "outDir": "dist",
    "strict": false,
    "esModuleInterop": true,
    "skipLibCheck": true
  },
  "include": ["src"]
}
`],
      ['sso/saml_config.py', `from saml2 import BINDING_HTTP_POST

BASE = "https://portal.example.com"

CONFIG = {
    "entityid": f"{BASE}/saml2/metadata/",
    "service": {
        "sp": {
            "name": "Portal",
            "endpoints": {
                "assertion_consumer_service": [(f"{BASE}/saml2/acs/", BINDING_HTTP_POST)],
            },
            "allow_unsolicited": False,
            "authn_requests_signed": True,
            "want_assertions_signed": True,
            "want_response_signed": True,
        },
    },
    "metadata": {"local": ["/etc/portal/idp-metadata.xml"]},
}
`],
      ['internal/sso/provider.go', `package sso

import (
	saml2 "github.com/russellhaering/gosaml2"
	dsig "github.com/russellhaering/goxmldsig"
)

func NewProvider(cfg Config, store dsig.X509CertificateStore, key dsig.X509KeyStore) *saml2.SAMLServiceProvider {
	return &saml2.SAMLServiceProvider{
		IdentityProviderSSOURL:      cfg.IdpURL,
		IdentityProviderIssuer:      cfg.IdpIssuer,
		ServiceProviderIssuer:       "https://app.example.com",
		AssertionConsumerServiceURL: "https://app.example.com/saml/acs",
		SignAuthnRequests:           true,
		AudienceURI:                 "https://app.example.com",
		IDPCertificateStore:         store,
		SPKeyStore:                  key,
	}
}
`],
      ['app/controllers/saml_controller.rb', `class SamlController < ApplicationController
  skip_before_action :verify_authenticity_token, only: :consume

  def consume
    response = OneLogin::RubySaml::Response.new(
      params[:SAMLResponse],
      settings: saml_settings,
      matches_request_id: session.delete(:saml_request_id)
    )

    if response.is_valid?
      session[:user_id] = User.find_by!(email: response.nameid).id
      redirect_to root_path
    else
      redirect_to login_path, alert: "Sign-in failed"
    end
  end
end
`],
    ],
  },
  'colosseum-f-021': {
    bad: [
      ['web/src/auth/login.ts', `import { config } from '../config';

export function startLogin() {
  const query = new URLSearchParams({
    client_id: config.clientId,
    redirect_uri: \`\${window.location.origin}/callback\`,
    response_type: 'token',
    scope: 'openid profile email',
    state: crypto.randomUUID(),
  });
  window.location.assign(\`\${config.issuer}/authorize?\${query}\`);
}
`, 7],
      ['app/auth/routes.py', `from urllib.parse import quote

from flask import Blueprint, redirect

from app.config import AUTHORIZE_URL, CLIENT_ID

bp = Blueprint("auth", __name__)
CALLBACK = quote("https://app.example.com/auth/callback", safe="")


@bp.get("/login")
def login():
    return redirect(f"{AUTHORIZE_URL}?response_type=code&client_id={CLIENT_ID}&redirect_uri={CALLBACK}&scope=openid+email")
`, 13],
      ['src/oauth/authorize.js', `const { findClient } = require('./clients');

async function checkRequest(req, res, next) {
  const { client_id: clientId, redirect_uri: redirectUri } = req.query;
  const client = await findClient(String(clientId));
  if (!client) return res.status(400).send('Unknown client');

  if (!String(redirectUri).startsWith(client.redirectUri)) {
    return res.status(400).send('This return address is not registered');
  }
  req.oauth = { client, redirectUri };
  return next();
}

module.exports = { checkRequest };
`, 8],
      ['keycloak/clients/shop.json', `{
  "clientId": "shop-web",
  "name": "Shop",
  "enabled": true,
  "protocol": "openid-connect",
  "publicClient": true,
  "standardFlowEnabled": true,
  "implicitFlowEnabled": false,
  "directAccessGrantsEnabled": false,
  "redirectUris": ["*"],
  "webOrigins": ["https://shop.example.com"],
  "attributes": {
    "pkce.code.challenge.method": "S256"
  }
}
`, 10],
      ['web/.env.production', `VITE_API_URL=https://api.example.com
VITE_OAUTH_ISSUER=https://login.example.com
VITE_OAUTH_CLIENT_ID=shop-web
VITE_OAUTH_CLIENT_SECRET=example-client-secret
VITE_APP_ENVIRONMENT=production
`, 4],
      ['src/Identity/Clients.cs', `using Duende.IdentityServer.Models;

namespace Identity;

public static class Clients
{
    public static IEnumerable<Client> All =>
    [
        new Client
        {
            ClientId = "portal-spa",
            ClientName = "Portal",
            AllowedGrantTypes = GrantTypes.Implicit,
            RedirectUris = { "https://portal.example.com/callback" },
            PostLogoutRedirectUris = { "https://portal.example.com/" },
            AllowedScopes = { "openid", "profile", "orders" },
        },
    ];
}
`, 13],
      ['config/initializers/omniauth.rb', `Rails.application.config.middleware.use OmniAuth::Builder do
  provider :oauth2_generic,
           ENV.fetch("OAUTH_CLIENT_ID"),
           ENV.fetch("OAUTH_CLIENT_SECRET"),
           scope: "openid email",
           provider_ignores_state: true,
           client_options: {
             site: "https://login.example.com",
             authorize_url: "/oauth2/authorize",
             token_url: "/oauth2/token"
           }
end
`, 6],
      ['src/auth.ts', `import NextAuth from 'next-auth';

export const { handlers, auth, signIn, signOut } = NextAuth({
  providers: [
    {
      id: 'company',
      name: 'Company account',
      type: 'oidc',
      issuer: 'https://login.example.com',
      clientId: process.env.AUTH_COMPANY_ID,
      clientSecret: process.env.AUTH_COMPANY_SECRET,
      checks: ['none'],
    },
  ],
  session: { strategy: 'jwt' },
});
`, 12],
      ['infra/cognito.tf', `resource "aws_cognito_user_pool_client" "web" {
  name         = "web"
  user_pool_id = aws_cognito_user_pool.main.id

  allowed_oauth_flows_user_pool_client = true
  allowed_oauth_flows                  = ["implicit"]
  allowed_oauth_scopes                 = ["openid", "email"]
  callback_urls                        = ["https://app.example.com/callback"]
  logout_urls                          = ["https://app.example.com/"]
  supported_identity_providers         = ["COGNITO"]
  prevent_user_existence_errors        = "ENABLED"
}
`, 6],
    ],
    good: [
      ['server/auth/start.js', `const crypto = require('node:crypto');
const { issuer, clientId } = require('../config');

function startLogin(req, res) {
  const state = crypto.randomBytes(24).toString('base64url');
  const verifier = crypto.randomBytes(48).toString('base64url');
  req.session.oauth = { state, verifier };

  const query = new URLSearchParams({
    response_type: 'code',
    client_id: clientId,
    redirect_uri: 'https://app.example.com/callback',
    scope: 'openid email',
    state,
    code_challenge: crypto.createHash('sha256').update(verifier).digest('base64url'),
    code_challenge_method: 'S256',
  });
  res.redirect(\`\${issuer}/authorize?\${query}\`);
}

module.exports = { startLogin };
`],
      ['src/oauth/authorize.js', `const { findClient } = require('./clients');

async function checkRequest(req, res, next) {
  const { client_id: clientId, redirect_uri: redirectUri } = req.query;
  const client = await findClient(String(clientId));
  if (!client) return res.status(400).send('Unknown client');

  if (!client.redirectUris.includes(String(redirectUri))) {
    return res.status(400).send('This return address is not registered');
  }
  req.oauth = { client, redirectUri };
  return next();
}

module.exports = { checkRequest };
`],
      ['keycloak/clients/shop.json', `{
  "clientId": "shop-web",
  "name": "Shop",
  "enabled": true,
  "protocol": "openid-connect",
  "publicClient": true,
  "standardFlowEnabled": true,
  "implicitFlowEnabled": false,
  "directAccessGrantsEnabled": false,
  "redirectUris": ["https://shop.example.com/callback"],
  "webOrigins": ["https://shop.example.com"],
  "attributes": {
    "pkce.code.challenge.method": "S256"
  }
}
`],
      ['server/auth/strategy.js', `const passport = require('passport');
const OAuth2Strategy = require('passport-oauth2');
const { findOrCreateUser } = require('../users');

passport.use(new OAuth2Strategy({
  authorizationURL: 'https://login.example.com/oauth2/authorize',
  tokenURL: 'https://login.example.com/oauth2/token',
  clientID: process.env.OAUTH_CLIENT_ID,
  clientSecret: process.env.OAUTH_CLIENT_SECRET,
  callbackURL: 'https://app.example.com/auth/callback',
  state: true,
  pkce: true,
}, (accessToken, refreshToken, profile, done) => {
  findOrCreateUser(profile).then((user) => done(null, user), done);
}));
`],
      ['src/Identity/Clients.cs', `using Duende.IdentityServer.Models;

namespace Identity;

public static class Clients
{
    public static IEnumerable<Client> All =>
    [
        new Client
        {
            ClientId = "portal-spa",
            ClientName = "Portal",
            AllowedGrantTypes = GrantTypes.Code,
            RequirePkce = true,
            RequireClientSecret = false,
            RedirectUris = { "https://portal.example.com/callback" },
            AllowedScopes = { "openid", "profile", "orders" },
        },
    ];
}
`],
      ['web/src/tickets/api.ts', `import { api } from '../api';

export type Ticket = { id: number; title: string; state: 'open' | 'closed' };

export function openTickets(project: string): Promise<Ticket[]> {
  const query = new URLSearchParams({ state: 'open', per_page: '50', sort: 'updated' });
  return api.get(\`/projects/\${encodeURIComponent(project)}/tickets?\${query}\`);
}

export function closeTicket(id: number): Promise<Ticket> {
  return api.patch(\`/tickets/\${id}\`, { state: 'closed' });
}
`],
    ],
  },
  'colosseum-f-022': {
    bad: [
      ['src/app.js', `const express = require('express');
const cors = require('cors');
const session = require('./session');
const routes = require('./routes');

const app = express();

app.use(cors({ origin: true, credentials: true }));
app.use(session);
app.use(express.json());
app.use('/api', routes);

module.exports = app;
`, 8],
      ['api/_cors.ts', `import type { NextApiHandler, NextApiRequest, NextApiResponse } from 'next';

export const withCors = (handler: NextApiHandler) => async (req: NextApiRequest, res: NextApiResponse) => {
  res.setHeader('Access-Control-Allow-Credentials', 'true');
  res.setHeader('Access-Control-Allow-Origin', req.headers.origin ?? '*');
  res.setHeader('Access-Control-Allow-Methods', 'GET,POST,PATCH,DELETE,OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'content-type,authorization');
  if (req.method === 'OPTIONS') {
    return res.status(204).end();
  }
  return handler(req, res);
};
`, 5],
      ['nginx/api.conf', `server {
    listen 443 ssl;
    server_name api.example.com;

    ssl_certificate     /etc/nginx/tls/api.crt;
    ssl_certificate_key /etc/nginx/tls/api.key;

    location / {
        add_header Access-Control-Allow-Origin $http_origin always;
        add_header Access-Control-Allow-Credentials true always;
        add_header Access-Control-Allow-Headers "Authorization, Content-Type" always;
        proxy_pass http://127.0.0.1:3000;
    }
}
`, 9],
      ['src/main/java/com/example/api/CorsConfig.java', `package com.example.api;

import java.util.List;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.web.cors.CorsConfiguration;
import org.springframework.web.cors.CorsConfigurationSource;
import org.springframework.web.cors.UrlBasedCorsConfigurationSource;

@Configuration
public class CorsConfig {

    @Bean
    CorsConfigurationSource corsConfigurationSource() {
        CorsConfiguration configuration = new CorsConfiguration();
        configuration.setAllowedOriginPatterns(List.of("*"));
        configuration.setAllowedMethods(List.of("GET", "POST", "PUT", "DELETE"));
        configuration.setAllowedHeaders(List.of("*"));
        configuration.setAllowCredentials(true);
        UrlBasedCorsConfigurationSource source = new UrlBasedCorsConfigurationSource();
        source.registerCorsConfiguration("/**", configuration);
        return source;
    }
}
`, 16],
      ['app/main.py', `from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.routers import orders, users

app = FastAPI(title="Orders")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(orders.router)
app.include_router(users.router)
`, 10],
      ['server/cors.js', `module.exports = function cors(req, res, next) {
  const { origin } = req.headers;
  if (origin && origin.endsWith('example.com')) {
    res.header('Access-Control-Allow-Origin', origin);
    res.header('Access-Control-Allow-Credentials', 'true');
    res.header('Vary', 'Origin');
  }
  if (req.method === 'OPTIONS') return res.sendStatus(204);
  return next();
};
`, 3],
      ['cmd/api/cors.go', `package main

import (
	"net/http"

	"github.com/rs/cors"
)

func withCors(next http.Handler) http.Handler {
	return cors.New(cors.Options{
		AllowOriginFunc:  func(origin string) bool { return true },
		AllowedMethods:   []string{"GET", "POST", "PATCH", "DELETE"},
		AllowedHeaders:   []string{"Authorization", "Content-Type"},
		AllowCredentials: true,
		MaxAge:           600,
	}).Handler(next)
}
`, 11],
      ['src/Api/Program.cs', `var builder = WebApplication.CreateBuilder(args);

builder.Services.AddControllers();
builder.Services.AddCors(options => options.AddPolicy("web", policy => policy
    .SetIsOriginAllowed(_ => true)
    .AllowAnyHeader()
    .AllowAnyMethod()
    .AllowCredentials()));

var app = builder.Build();

app.UseCors("web");
app.UseAuthentication();
app.UseAuthorization();
app.MapControllers();
app.Run();
`, 5],
      ['template.yaml', `AWSTemplateFormatVersion: '2010-09-09'
Transform: AWS::Serverless-2016-10-31
Description: Orders API

Resources:
  OrdersApi:
    Type: AWS::Serverless::HttpApi
    Properties:
      CorsConfiguration:
        AllowOrigins:
          - "https://*"
        AllowMethods: [GET, POST, DELETE]
        AllowHeaders: [authorization, content-type]
        AllowCredentials: true

  OrdersFunction:
    Type: AWS::Serverless::Function
    Properties:
      Handler: src/orders.handler
      Runtime: nodejs22.x
`, 11],
      ['public/api.php', `<?php
require __DIR__ . '/../lib/session.php';

header('Access-Control-Allow-Origin: ' . ($_SERVER['HTTP_ORIGIN'] ?? '*'));
header('Access-Control-Allow-Credentials: true');
header('Access-Control-Allow-Headers: Content-Type');

if ($_SERVER['REQUEST_METHOD'] === 'OPTIONS') {
    http_response_code(204);
    exit;
}

header('Content-Type: application/json');
echo json_encode(current_account());
`, 4],
      ['config/settings/production.py', `from .base import *  # noqa: F403

DEBUG = False
ALLOWED_HOSTS = ["api.example.com"]

INSTALLED_APPS += ["corsheaders"]  # noqa: F405
MIDDLEWARE.insert(0, "corsheaders.middleware.CorsMiddleware")  # noqa: F405

CORS_ALLOW_ALL_ORIGINS = True
CORS_ALLOW_CREDENTIALS = True

SESSION_COOKIE_SECURE = True
CSRF_COOKIE_SECURE = True
`, 9],
    ],
    good: [
      ['src/app.js', `const express = require('express');
const cors = require('cors');
const session = require('./session');
const routes = require('./routes');

const app = express();

app.use(cors({
  origin: ['https://app.example.com', 'https://admin.example.com'],
  credentials: true,
}));
app.use(session);
app.use(express.json());
app.use('/api', routes);

module.exports = app;
`],
      ['nginx/api.conf', `map $http_origin $cors_origin {
    default "";
    "https://app.example.com" $http_origin;
    "https://admin.example.com" $http_origin;
}

server {
    listen 443 ssl;
    server_name api.example.com;

    ssl_certificate     /etc/nginx/tls/api.crt;
    ssl_certificate_key /etc/nginx/tls/api.key;

    location / {
        add_header Access-Control-Allow-Origin $cors_origin always;
        add_header Access-Control-Allow-Credentials true always;
        add_header Vary Origin always;
        proxy_pass http://127.0.0.1:3000;
    }
}
`],
      ['nginx/static.conf', `server {
    listen 443 ssl;
    server_name static.example.com;
    root /srv/static;

    ssl_certificate     /etc/nginx/tls/static.crt;
    ssl_certificate_key /etc/nginx/tls/static.key;

    location ~* \\.(?:woff2?|ttf)$ {
        add_header Access-Control-Allow-Origin "*";
        add_header Cache-Control "public, max-age=31536000, immutable";
    }
}
`],
      ['app/main.py', `from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.config import settings
from app.routers import orders, users

app = FastAPI(title="Orders")

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.web_origins,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PATCH"],
    allow_headers=["authorization", "content-type"],
)

app.include_router(orders.router)
app.include_router(users.router)
`],
      ['src/Api/Program.cs', `var builder = WebApplication.CreateBuilder(args);

builder.Services.AddControllers();
builder.Services.AddCors(options => options.AddPolicy("web", policy => policy
    .WithOrigins("https://app.example.com")
    .AllowAnyHeader()
    .AllowAnyMethod()
    .AllowCredentials()));

var app = builder.Build();

app.UseCors("web");
app.UseAuthentication();
app.UseAuthorization();
app.MapControllers();
app.Run();
`],
      ['server/cors.js', `const SUBDOMAIN = /^https:\\/\\/[a-z0-9-]+\\.example\\.com$/;

module.exports = function cors(req, res, next) {
  const { origin } = req.headers;
  if (origin && SUBDOMAIN.test(origin)) {
    res.header('Access-Control-Allow-Origin', origin);
    res.header('Access-Control-Allow-Credentials', 'true');
    res.header('Vary', 'Origin');
  }
  if (req.method === 'OPTIONS') return res.sendStatus(204);
  return next();
};
`],
    ],
  },
  'colosseum-f-023': {
    bad: [
      ['public/js/embed.js', `(function () {
  var frame = document.getElementById('checkout');

  window.addEventListener('message', function (event) {
    if (event.data.type === 'resize') {
      frame.style.height = event.data.height + 'px';
    }
    if (event.data.type === 'done') {
      window.location.href = event.data.next;
    }
  });
})();
`, 4],
      ['src/pages/LoginPopup.tsx', `import { useEffect } from 'react';
import { useSearchParams } from 'react-router-dom';
import { exchangeCode } from '../auth/api';

export function LoginPopup() {
  const [params] = useSearchParams();

  useEffect(() => {
    exchangeCode(params.get('code') ?? '').then((session) => {
      window.opener.postMessage({ type: 'signed-in', token: session.token, email: session.email }, '*');
      window.close();
    });
  }, [params]);

  return <p>One moment, you are being signed in.</p>;
}
`, 10],
      ['src/lib/bridge.js', `export function listenToPortal(onUser) {
  window.addEventListener('message', (event) => {
    if (event.origin.indexOf('portal.example.com') === -1) return;
    if (event.data?.type === 'user') {
      onUser(event.data.user);
    }
  });
}
`, 3],
      ['public/js/legacy.js', `// lets shop.example.com and pay.example.com read each other's frames
document.domain = 'example.com';

function frameTotal() {
  var frame = window.frames.basket;
  return frame && frame.document.getElementById('total').textContent;
}

document.getElementById('total').textContent = frameTotal() || '0.00';
`, 2],
      ['extension/background.js', `const state = { token: null };

chrome.storage.local.get('token').then((stored) => {
  state.token = stored.token ?? null;
});

chrome.runtime.onMessageExternal.addListener((message, sender, sendResponse) => {
  if (message.type === 'get-token') {
    sendResponse({ token: state.token });
  }
  if (message.type === 'open') {
    chrome.tabs.create({ url: message.url });
  }
});
`, 7],
      ['extension/manifest.json', `{
  "manifest_version": 3,
  "name": "Note Keeper",
  "version": "1.3.0",
  "action": { "default_popup": "popup.html" },
  "background": { "service_worker": "background.js" },
  "permissions": ["storage"],
  "web_accessible_resources": [
    { "resources": ["*"], "matches": ["<all_urls>"] }
  ]
}
`, 9],
      ['src/hooks/useEmbedMessages.ts', `import { useEffect } from 'react';
import { useRouter } from 'next/router';

export function useEmbedMessages() {
  const router = useRouter();

  useEffect(() => {
    const onMessage = (event: MessageEvent) => {
      if (event.data?.type === 'navigate') {
        router.push(event.data.path);
      }
    };
    window.addEventListener('message', onMessage);
    return () => window.removeEventListener('message', onMessage);
  }, [router]);
}
`, 13],
    ],
    good: [
      ['public/js/embed.js', `(function () {
  var frame = document.getElementById('checkout');

  window.addEventListener('message', function (event) {
    if (event.origin !== 'https://pay.example.com') return;
    if (event.data.type === 'resize') {
      frame.style.height = Number(event.data.height) + 'px';
    }
  });

  frame.contentWindow.postMessage({ type: 'start', basket: frame.dataset.basket }, 'https://pay.example.com');
})();
`],
      ['widget/src/height.js', `// The widget only tells the page around it how tall it is.
const report = () => {
  window.parent.postMessage({ type: 'widget-height', height: document.documentElement.scrollHeight }, '*');
};

new ResizeObserver(report).observe(document.body);
window.addEventListener('load', report);
`],
      ['src/workers/resize.worker.js', `import { resize } from '../lib/resize.js';

self.addEventListener('message', async (event) => {
  const { id, bitmap, width } = event.data;
  const blob = await resize(bitmap, width);
  self.postMessage({ id, blob });
});
`],
      ['src/lib/live-orders.js', `export function watchOrders(onOrder) {
  const socket = new WebSocket('wss://live.example.com/orders');

  socket.addEventListener('message', (event) => {
    const { type, order } = JSON.parse(event.data);
    if (type === 'order') onOrder(order);
  });
  socket.addEventListener('close', () => setTimeout(() => watchOrders(onOrder), 2000));

  return () => socket.close();
}
`],
      ['src/hooks/useEmbedMessages.ts', `import { useEffect } from 'react';
import { useRouter } from 'next/router';

const TRUSTED = new Set(['https://portal.example.com', 'https://admin.example.com']);

export function useEmbedMessages() {
  const router = useRouter();

  useEffect(() => {
    const onMessage = (event: MessageEvent) => {
      if (!TRUSTED.has(event.origin)) return;
      if (event.data?.type === 'navigate' && event.data.path === '/orders') {
        router.push('/orders');
      }
    };
    window.addEventListener('message', onMessage);
    return () => window.removeEventListener('message', onMessage);
  }, [router]);
}
`],
      ['extension/manifest.json', `{
  "manifest_version": 3,
  "name": "Note Keeper",
  "version": "1.3.0",
  "action": { "default_popup": "popup.html" },
  "background": { "service_worker": "background.js" },
  "permissions": ["storage"],
  "web_accessible_resources": [
    { "resources": ["note.svg"], "matches": ["https://notes.example.com/*"] }
  ],
  "externally_connectable": {
    "matches": ["https://notes.example.com/*"]
  }
}
`],
    ],
  },
  'colosseum-f-024': {
    bad: [
      ['Dockerfile', `FROM nginx:1.27-alpine
COPY nginx.conf /etc/nginx/conf.d/default.conf
COPY . /usr/share/nginx/html
EXPOSE 80
HEALTHCHECK CMD wget -qO- http://127.0.0.1/ || exit 1
`, 3],
      ['server.js', `const path = require('path');
const express = require('express');

const app = express();

app.use(express.static(__dirname));

app.get('*', (req, res) => {
  res.sendFile(path.join(__dirname, 'index.html'));
});

app.listen(process.env.PORT || 3000);
`, 6],
      ['scripts/deploy.sh', `#!/usr/bin/env bash
set -euo pipefail

HOST=deploy@192.0.2.10

echo "Sending the site to $HOST"
rsync -avz --delete ./ "$HOST:/var/www/html/"
ssh "$HOST" 'sudo systemctl reload nginx'
echo "Done"
`, 7],
      ['scripts/setup-web.sh', `#!/bin/sh
set -e

apt-get update
apt-get install -y apache2 git php libapache2-mod-php

rm -rf /var/www/html
git clone https://git.example.com/shop/site.git /var/www/html
chown -R www-data:www-data /var/www/html

a2enmod rewrite
systemctl restart apache2
`, 8],
      ['main.go', `package main

import (
	"log"
	"net/http"
)

func main() {
	http.Handle("/", http.FileServer(http.Dir(".")))

	log.Println("listening on :8080")
	log.Fatal(http.ListenAndServe(":8080", nil))
}
`, 9],
      ['app.py', `from flask import Flask, jsonify

app = Flask(__name__, static_folder=".", static_url_path="")


@app.get("/")
def index():
    return app.send_static_file("index.html")


@app.get("/api/status")
def status():
    return jsonify(ok=True)
`, 3],
      ['.github/workflows/deploy.yml', `name: Deploy

on:
  push:
    branches: [main]

permissions:
  contents: read
  id-token: write

jobs:
  deploy:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: aws-actions/configure-aws-credentials@v4
        with:
          role-to-assume: \${{ vars.DEPLOY_ROLE }}
          aws-region: us-east-1
      - run: aws s3 sync . s3://www.example.com --delete
`, 20],
      ['src/static.js', `const path = require('path');
const express = require('express');

const router = express.Router();

router.use('/files', express.static(path.join(__dirname, '../public'), {
  dotfiles: 'allow',
  maxAge: '1h',
}));

module.exports = router;
`, 7],
    ],
    good: [
      ['Dockerfile', `FROM node:22-slim AS build
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci
COPY . .
RUN npm run build

FROM nginx:1.27-alpine
COPY nginx.conf /etc/nginx/conf.d/default.conf
COPY --from=build /app/dist /usr/share/nginx/html
EXPOSE 80
`],
      ['server.js', `const path = require('path');
const express = require('express');

const app = express();
const publicDir = path.join(__dirname, 'public');

app.use(express.static(publicDir, { dotfiles: 'ignore', maxAge: '1h' }));

app.get('*', (req, res) => {
  res.sendFile(path.join(publicDir, 'index.html'));
});

app.listen(process.env.PORT || 3000);
`],
      ['scripts/deploy.sh', `#!/usr/bin/env bash
set -euo pipefail

HOST=deploy@192.0.2.10

npm ci
npm run build

echo "Sending the site to $HOST"
rsync -avz --delete dist/ "$HOST:/var/www/html/"
rsync -avz --exclude='.git' --exclude='.env' ./ "$HOST:/srv/shop/"
ssh "$HOST" 'sudo systemctl reload nginx'
`],
      ['nginx/site.conf', `server {
    listen 443 ssl;
    server_name www.example.com;
    root /var/www/site/public;
    index index.html;

    ssl_certificate     /etc/nginx/tls/www.crt;
    ssl_certificate_key /etc/nginx/tls/www.key;

    location ~ /\\.(?!well-known) {
        deny all;
        return 404;
    }

    location / {
        try_files $uri $uri/ =404;
    }
}
`],
      ['main.go', `package main

import (
	"log"
	"net/http"
)

func main() {
	http.Handle("/", http.FileServer(http.Dir("./public")))

	log.Println("listening on :8080")
	log.Fatal(http.ListenAndServe(":8080", nil))
}
`],
      ['.github/workflows/deploy.yml', `name: Deploy

on:
  push:
    branches: [main]

permissions:
  contents: read
  id-token: write

jobs:
  deploy:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with:
          node-version: 22
      - run: npm ci && npm run build
      - uses: aws-actions/configure-aws-credentials@v4
        with:
          role-to-assume: \${{ vars.DEPLOY_ROLE }}
          aws-region: us-east-1
      - run: aws s3 sync ./dist s3://www.example.com --delete
`],
    ],
  },
};
