using System;

namespace IdentityServer.Quickstart.Home
{
    /// <summary>Who runs the service. Comes from the environment because the repo is public.</summary>
    public record Operator(string Name, string Street, string City, string Phone, string Email)
    {
        public static Operator FromEnvironment() => new(Read("NAME"), Read("STREET"), Read("CITY"), Read("PHONE"), Read("EMAIL"));

        private static string Read(string name) => Environment.GetEnvironmentVariable("OPERATOR_" + name) ?? "";
    }
}
