using System.Data.Common;
using System.Diagnostics;
using Microsoft.AspNetCore.Mvc;
using Newtonsoft.Json;

// DELIBERATELY VULNERABLE. Never deploy it.
[ApiController]
public class UsersController : ControllerBase
{
    private readonly DbConnection db;

    public UsersController(DbConnection connection)
    {
        db = connection;
    }

    [HttpGet("/users")]
    public string Users()
    {
        string name = Request.Query["name"].ToString();
        using var command = db.CreateCommand();
        command.CommandText = "SELECT id FROM users WHERE name = '" + name + "'";
        return JsonConvert.SerializeObject(command.ExecuteScalar());
    }

    [HttpGet("/ping")]
    public void Ping()
    {
        string host = Request.Query["host"].ToString();
        Process.Start("sh", "-c \"ping -c 1 " + host + "\"");
    }
}
