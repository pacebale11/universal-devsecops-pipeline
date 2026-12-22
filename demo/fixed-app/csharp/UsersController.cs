using System.Data.Common;
using System.Net;
using System.Net.NetworkInformation;
using Microsoft.AspNetCore.Mvc;
using Newtonsoft.Json;

// The same service as ../../vulnerable-app/csharp, with every finding fixed.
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
        using var command = db.CreateCommand();
        command.CommandText = "SELECT id FROM users WHERE name = @name";
        var name = command.CreateParameter();
        name.ParameterName = "@name";
        name.Value = Request.Query["name"].ToString();
        command.Parameters.Add(name);
        return JsonConvert.SerializeObject(command.ExecuteScalar());
    }

    [HttpGet("/ping")]
    public ActionResult<bool> Ping()
    {
        if (!IPAddress.TryParse(Request.Query["host"].ToString(), out var host))
        {
            return BadRequest("host must be an IP address");
        }
        using var ping = new Ping();
        return ping.Send(host, 1000).Status == IPStatus.Success;
    }
}
