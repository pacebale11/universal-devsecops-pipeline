// Stand-in for a real database client, so that the demo needs no server.
module.exports = { query: async () => [{ id: 1, name: "demo" }] };
