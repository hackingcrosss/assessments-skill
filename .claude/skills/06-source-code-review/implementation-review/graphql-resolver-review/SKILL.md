---
name: graphql-resolver-review
description: >
  Review GraphQL resolver source code for security vulnerabilities including
  per-resolver authorization, query depth and complexity limiting, N+1 prevention,
  introspection controls, mutation validation, and batching limits. Use when reviewing
  GraphQL resolver source code for security vulnerabilities.
---

# GraphQL Resolver Source Code Security Review

## Purpose

Systematically review GraphQL schema definitions, resolver implementations, and middleware to identify authorization bypass, denial of service via deep/complex queries, data exposure through introspection, and input validation weaknesses that enable unauthorized data access or service disruption.

## Prerequisites

- Access to application source code (schema, resolvers, middleware, directives)
- Understanding of GraphQL execution model (parsing, validation, execution, response)
- Knowledge of the target GraphQL framework (Apollo Server, graphql-yoga, Strawberry, graphene)
- Familiarity with the application's authorization model and data access patterns

## Core Workflow

### Phase 1: Map GraphQL Schema and Resolvers

Identify all GraphQL components:

- Schema definition files (SDL or code-first)
- Resolver functions for queries, mutations, and subscriptions
- Custom directives (especially auth-related)
- DataLoader implementations
- Middleware and plugins (auth, logging, error handling)
- Context creation function (where auth/user is attached)

Search for: `typeDefs`, `resolvers`, `@Query`, `@Mutation`, `@Subscription`, `GraphQLObjectType`, `gql`, `schema`, `directive`, `DataLoader`.

### Phase 2: Per-Resolver Authorization Review

Examine authorization checks in resolvers:

**Vulnerable: No authorization in resolvers**
```javascript
// VULNERABLE - resolvers accessible to any authenticated user
const resolvers = {
  Query: {
    user: (_, { id }) => db.users.findById(id),  // Any user can query any user
    allUsers: () => db.users.findAll(),  // All users exposed
    adminStats: () => db.stats.getAll()  // Admin data without auth check
  },
  Mutation: {
    deleteUser: (_, { id }) => db.users.delete(id)  // No permission check
  }
};
```

**Vulnerable: Auth check only at query level, not nested resolvers**
```javascript
// VULNERABLE - top-level auth but nested fields leak data
const resolvers = {
  Query: {
    me: (_, __, context) => {
      if (!context.user) throw new AuthenticationError('Not authenticated');
      return context.user;
    }
  },
  User: {
    // No auth check on nested fields
    creditCard: (user) => db.creditCards.findByUser(user.id),
    ssn: (user) => db.users.getSensitiveData(user.id)
  }
};
```

**Secure: Per-resolver authorization**
```javascript
// SECURE - authorization at every resolver level
const resolvers = {
  Query: {
    user: (_, { id }, context) => {
      requireAuth(context);
      if (id !== context.user.id && !context.user.isAdmin) {
        throw new ForbiddenError('Access denied');
      }
      return db.users.findById(id);
    },
    adminStats: (_, __, context) => {
      requireRole(context, 'ADMIN');
      return db.stats.getAll();
    }
  },
  User: {
    creditCard: (user, _, context) => {
      if (user.id !== context.user.id) {
        return null;  // Only show own credit card
      }
      return db.creditCards.findByUser(user.id);
    }
  }
};
```

### Phase 3: Query Depth and Complexity Limiting

Review protections against resource exhaustion queries:

**Vulnerable: No depth or complexity limits**
```javascript
// VULNERABLE - allows deeply nested queries
const server = new ApolloServer({
  typeDefs,
  resolvers
  // No depth limit, no complexity analysis
});
// Attacker query:
// { user { friends { friends { friends { friends { ... } } } } } }
```

**Vulnerable: Alias-based batching not limited**
```graphql
# VULNERABLE - unbounded alias queries
query {
  a1: user(id: "1") { email }
  a2: user(id: "2") { email }
  a3: user(id: "3") { email }
  # ... 10000 aliases = 10000 resolver calls in one request
}
```

**Secure: Depth, complexity, and alias limits**
```javascript
// SECURE - multiple layers of protection
const depthLimit = require('graphql-depth-limit');
const { createComplexityLimitRule } = require('graphql-validation-complexity');

const server = new ApolloServer({
  typeDefs,
  resolvers,
  validationRules: [
    depthLimit(7),  // Max 7 levels deep
    createComplexityLimitRule(1000, {
      scalarCost: 1,
      objectCost: 10,
      listFactor: 20
    })
  ],
  plugins: [{
    requestDidStart() {
      return {
        didResolveOperation({ request, document }) {
          // Count aliases
          const aliasCount = countAliases(document);
          if (aliasCount > 20) {
            throw new Error('Too many aliases in query');
          }
        }
      };
    }
  }]
});
```

### Phase 4: Introspection Control Review

Examine introspection query handling:

**Vulnerable: Introspection enabled in production**
```javascript
// VULNERABLE - default Apollo Server enables introspection
const server = new ApolloServer({
  typeDefs,
  resolvers
  // introspection defaults to true - full schema exposed in production
});
```

**Secure: Disable introspection in production**
```javascript
// SECURE - introspection disabled in production
const server = new ApolloServer({
  typeDefs,
  resolvers,
  introspection: process.env.NODE_ENV !== 'production',
  plugins: [
    process.env.NODE_ENV === 'production'
      ? ApolloServerPluginLandingPageDisabled()
      : ApolloServerPluginLandingPageLocalDefault()
  ]
});
```

Also check for field suggestion leakage in error messages ("Did you mean...") which reveals schema structure. Disable or sanitize these in production via `formatError`.

### Phase 5: Mutation Input Validation Review

Examine input validation in mutation resolvers:

**Vulnerable: No input validation**
```javascript
// VULNERABLE - mutation input used directly
const resolvers = {
  Mutation: {
    createPost: (_, { input }, context) => {
      return db.posts.create({
        title: input.title,      // No length limit
        content: input.content,  // No sanitization
        authorId: input.authorId // User-supplied author ID (mass assignment)
      });
    }
  }
};
```

**Secure: Validated mutation inputs**
```javascript
// SECURE - input validation in resolvers
const resolvers = {
  Mutation: {
    createPost: (_, { input }, context) => {
      requireAuth(context);
      // Validate inputs
      if (!input.title || input.title.length > 200) {
        throw new UserInputError('Title must be 1-200 characters');
      }
      if (!input.content || input.content.length > 50000) {
        throw new UserInputError('Content must be 1-50000 characters');
      }
      return db.posts.create({
        title: sanitize(input.title),
        content: sanitize(input.content),
        authorId: context.user.id  // Server-set, not user-supplied
      });
    }
  }
};
```

### Phase 6: N+1 Query Prevention and DataLoader Review

Review DataLoader usage and potential data leakage:

**Vulnerable: N+1 queries without DataLoader**
```javascript
// VULNERABLE - N+1 query pattern
const resolvers = {
  Query: {
    posts: () => db.posts.findAll()  // 1 query
  },
  Post: {
    author: (post) => db.users.findById(post.authorId)
      // N queries - one per post, performance DoS
  }
};
```

**Vulnerable: DataLoader without access control**
```javascript
// VULNERABLE - DataLoader bypasses authorization
const userLoader = new DataLoader(async (ids) => {
  const users = await db.users.findByIds(ids);
  return ids.map(id => users.find(u => u.id === id));
  // No auth check - any user can load any user via batched query
});
```

**Secure: DataLoader with access control**
```javascript
// SECURE - DataLoader with per-user authorization
function createUserLoader(currentUser) {
  return new DataLoader(async (ids) => {
    const users = await db.users.findByIds(ids);
    return ids.map(id => {
      const user = users.find(u => u.id === id);
      if (!user) return null;
      // Filter sensitive fields based on viewer
      if (user.id !== currentUser.id && !currentUser.isAdmin) {
        return { id: user.id, name: user.name };  // Public fields only
      }
      return user;
    });
  });
}
```

### Phase 7: Subscription Access Control Review

Examine subscription security:

**Vulnerable: No subscription authorization**
```javascript
// VULNERABLE - anyone can subscribe to any events
const resolvers = {
  Subscription: {
    orderUpdated: {
      subscribe: () => pubsub.asyncIterator(['ORDER_UPDATED'])
      // No auth check - receives all order updates for all users
    }
  }
};
```

**Secure: Subscription with filtering and auth**
```javascript
// SECURE - authorized subscription with filtering
const resolvers = {
  Subscription: {
    orderUpdated: {
      subscribe: withFilter(
        (_, __, context) => {
          if (!context.user) throw new AuthenticationError('Not authenticated');
          return pubsub.asyncIterator(['ORDER_UPDATED']);
        },
        (payload, _, context) => {
          // Only receive updates for user's own orders
          return payload.orderUpdated.userId === context.user.id;
        }
      )
    }
  }
};
```

## Quick Reference

| Finding | Severity | Pattern |
|---------|----------|---------|
| No per-resolver authorization | Critical | Resolvers without auth checks |
| Introspection enabled in production | Medium | Missing `introspection: false` in prod |
| No query depth limit | High | Missing depth limiting validation rule |
| No query complexity limit | High | Missing cost analysis for queries |
| Unbounded alias queries | Medium | No limit on query aliases |
| N+1 without DataLoader | Medium | Nested resolvers without batching |
| DataLoader without auth | High | DataLoader returns unfiltered data |
| No mutation input validation | High | User input used without validation |
| Subscription without auth | High | Subscriptions without access control |
| Mass assignment in mutations | High | User-controlled fields for server-set values |
| Field suggestions in errors | Low | "Did you mean" in error messages |

## Constraints

- Authorization must be checked at every resolver level, not just top-level queries
- Query depth and complexity limits must be tuned to the actual schema to avoid blocking legitimate queries
- Introspection should be disabled in production but may be needed for partner/internal APIs behind auth
- DataLoaders are request-scoped; verify they are created per-request, not shared globally
- Error messages should not expose internal schema structure or implementation details
- Subscription connections are long-lived; verify authentication is re-validated or token expiry is enforced
- GraphQL batching (multiple operations in one request) needs separate rate limiting
