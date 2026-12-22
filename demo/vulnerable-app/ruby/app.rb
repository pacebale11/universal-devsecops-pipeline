# DELIBERATELY VULNERABLE. Never deploy it.
require "sinatra"
require_relative "db"

get "/users" do
  DB.execute("SELECT id, name FROM users WHERE name = '#{params[:name]}'").to_s
end

get "/ping" do
  system("ping -c 1 #{params[:host]}")
  "done"
end
