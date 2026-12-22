# The same service as ../../vulnerable-app/ruby, with every finding fixed.
require "ipaddr"
require "sinatra"
require_relative "db"

get "/users" do
  DB.execute("SELECT id, name FROM users WHERE name = ?", [params[:name].to_s]).to_s
end

get "/ping" do
  begin
    host = IPAddr.new(params[:host].to_s)
  rescue IPAddr::Error
    halt 400, "host must be an IP address"
  end
  system("ping", "-c", "1", "--", host.to_s) ? "reachable" : "not reachable"
end
