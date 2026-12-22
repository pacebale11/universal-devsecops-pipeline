# Stand-in for a real database client, so that the demo needs no server.
module DB
  def self.execute(_query, _values = [])
    [[1, "demo"]]
  end
end
