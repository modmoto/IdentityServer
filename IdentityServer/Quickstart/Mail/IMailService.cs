using System;
using System.IO;
using System.Linq;
using System.Threading.Tasks;
using AspNetCore.Identity.Mongo.Model;
using IdentityServer.Quickstart.Account;
using IdentityServer.Quickstart.Branding;
using MailKit;
using MailKit.Net.Smtp;
using Microsoft.Extensions.Logging;
using MimeKit;
using MongoDB.Driver;

namespace IdentityServer.Quickstart.Mail
{
    public interface IMailService
    {
        Task<MailState> SendMail(string email, NewAccountMail mailBody);
        Task<MailState> SendMail(string email, ResetPasswordMailModel mailBody);
        Task SendNewSeasonMails(string listDeadline, string seasonStart);
        void NotifyNewUser(string email, string name, string signedUpWith, string system);
    }

    public class MailService : IMailService
    {
        private const string OperatorAddress = "simonheiss87@gmail.com";

        private readonly IMailRenderer _emailEngine;
        private readonly ILogger _logger;
        private readonly IMongoCollection<MongoUser> _userStore;

        private readonly bool _isTestMode = string.Equals(Environment.GetEnvironmentVariable("IS_TEST_MODE"), "true", StringComparison.OrdinalIgnoreCase);

        public MailService(IMailRenderer emailEngine, ILogger<IMailService> logger, IMongoCollection<MongoUser> userStore)
        {
            _emailEngine = emailEngine;
            _logger = logger;
            _userStore = userStore;
        }
        
        public async Task<MailState> SendMail(string email, NewAccountMail mailBody)
        {
            try
            {
                return await SendMailForReal(email, mailBody.Name, mailBody.Subject, true, "/Views/Emails/NewAccountMail.cshtml", mailBody);
            }
            catch (Exception e)
            {
                _logger.LogError(e, "Mail sending failed");
                return MailState.Error;
            }
        }

        public async Task<MailState> SendMail(string email, ResetPasswordMailModel mailBody)
        {
            try
            {
                return await SendMailForReal(email, email, mailBody.Subject, false, "/Views/Emails/ResetPasswordAccountMail.cshtml", mailBody);
            }
            catch (Exception e)
            {
                _logger.LogError(e, "Mail sending failed");
                return MailState.Error;
            }
        }

        public async Task SendNewSeasonMails(string listDeadline, string seasonStart)
        {
            var allUsers = await _userStore.Find(user => true).ToListAsync();
            for (var index = 0; index < allUsers.Count; index++)
            {
                var user = allUsers[index];
                var userName = user.Claims.FirstOrDefault(c => c.ClaimType == "given_name")?.ClaimValue;
                var newSeasonModel = new NewSeasonModel(listDeadline, seasonStart, userName);
                try
                {
                    await SendMailForReal(user.Email, userName, newSeasonModel.Subject, true, "/Views/Emails/NewSeasonMail.cshtml", newSeasonModel);
                    _logger.LogInformation($"Mail {index + 1}/{allUsers.Count} sent to: {user.Email}");
                }
                catch (Exception e)
                {
                    _logger.LogError($"Mail {index + 1}/{allUsers.Count} failed to: {user.Email}", e.Message);
                }
            }
        }

        /// <summary>
        /// Tells the operator about a new account. Runs in the background: signing in must neither wait for the
        /// mail server nor fail with it.
        /// </summary>
        public void NotifyNewUser(string email, string name, string signedUpWith, string system)
        {
            var stage = Environment.GetEnvironmentVariable("IDENTITY_BASE_URI");
            var mailMessage = new MimeMessage();
            mailMessage.To.Add(new MailboxAddress("Simon", OperatorAddress));
            mailMessage.Subject = $"Neuer User bei {system}: {email}";
            mailMessage.Body = new TextPart("plain")
            {
                Text = $"Name: {name}\nE-Mail: {email}\nAnmeldung über: {signedUpWith}\nSystem: {system}\n\n" +
                       $"Verwalten: https://{stage}/admin\n",
            };

            _ = Task.Run(async () =>
            {
                try
                {
                    await Send(mailMessage);
                }
                catch (Exception e)
                {
                    _logger.LogError(e, "New user notice failed");
                }
            });
        }

        private static async Task Send(MimeMessage mailMessage, string sender = "Fading Flame")
        {
            mailMessage.From.Add(new MailboxAddress(sender, "info@fading-flame.com"));
            // MailKit 4.4+ sends REQUIRETLS (RFC 8689) by default. Strato accepts the mail,
            // then silently drops it. Opting out with this header makes Strato deliver it.
            mailMessage.Headers.Add("TLS-Required", "No");

            using var smtpClient = new SmtpClient();
            await smtpClient.ConnectAsync("smtp.strato.de", 465, true);
            await smtpClient.AuthenticateAsync("info@fading-flame.com", Environment.GetEnvironmentVariable("MAIL_PASSWORD"));
            await smtpClient.SendAsync(mailMessage);
            await smtpClient.DisconnectAsync(true);
        }

        private async Task<MailState> SendMailForReal<T>(string email, string name, string subject, bool sendBccCopy,
            string emailPath, T mailBody) where T : MailModelBase
        {
            var mailMessage = new MimeMessage();
            var bodyBuilder = new BodyBuilder();
            
            // the layouts show the app's logo as "cid:brand-logo"
            var brand = mailBody.Brand;
            if (brand.MailImage != null)
            {
                var image = await bodyBuilder.LinkedResources.AddAsync(Path.Combine(AppDomain.CurrentDomain.BaseDirectory, brand.MailImage));
                image.ContentId = "brand-logo";
            }

            var emailText = await _emailEngine.RenderViewToStringAsync(emailPath, mailBody);

            if (_isTestMode)
            {
                mailMessage.To.Add(new MailboxAddress(OperatorAddress, OperatorAddress));
            }
            else
            {
                mailMessage.To.Add(new MailboxAddress(name, email));
            }

            if (sendBccCopy)
            {
                mailMessage.Bcc.Add(new MailboxAddress("Simon", OperatorAddress));
            }

            mailMessage.Subject = subject;
            bodyBuilder.HtmlBody = emailText;
            
            mailMessage.Body = bodyBuilder.ToMessageBody();
            await Send(mailMessage, brand.IsDefault ? Brand.FadingFlame.Name : brand.Name);

            return MailState.Sent;
        }
    }
}