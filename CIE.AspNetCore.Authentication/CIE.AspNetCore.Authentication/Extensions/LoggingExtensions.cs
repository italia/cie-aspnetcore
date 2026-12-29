using Microsoft.Extensions.Logging;
using System;

namespace CIE.AspNetCore.Authentication.Extensions
{
    internal static class LoggingExtensions
    {
        private static Action<ILogger, Exception> _exceptionProcessingMessage;
        private static Action<ILogger, string, Exception> _malformedRedirectUri;
        private static Action<ILogger, Exception> _remoteSignOutHandledResponse;
        private static Action<ILogger, Exception> _remoteSignOutFailed;
        private static Action<ILogger, Exception> _remoteSignOutSkipped;
        private static Action<ILogger, Exception> _remoteSignOut;

        private static readonly Action<ILogger, string, Exception> _metadataRefreshFailed;

        static LoggingExtensions()
        {
            _exceptionProcessingMessage = LoggerMessage.Define(
                eventId: 3,
                logLevel: LogLevel.Error,
                formatString: "Exception occurred while processing message.");
            _malformedRedirectUri = LoggerMessage.Define<string>(
                eventId: 4,
                logLevel: LogLevel.Warning,
                formatString: "The sign-out redirect URI '{0}' is malformed.");
            _remoteSignOutHandledResponse = LoggerMessage.Define(
               eventId: 5,
               logLevel: LogLevel.Debug,
               formatString: "RemoteSignOutContext.HandledResponse");
            _remoteSignOutSkipped = LoggerMessage.Define(
               eventId: 6,
               logLevel: LogLevel.Debug,
               formatString: "RemoteSignOutContext.Skipped");
            _remoteSignOutFailed = LoggerMessage.Define(
               eventId: 7,
               logLevel: LogLevel.Error,
               formatString: "RemoteSignOutContext.Failed");
            _remoteSignOut = LoggerMessage.Define(
               eventId: 8,
               logLevel: LogLevel.Information,
               formatString: "Remote signout request processed.");
            _metadataRefreshFailed = LoggerMessage.Define<string>(
               eventId: 9,
               logLevel: LogLevel.Warning,
               formatString: "Unable to refresh the metadata of the identity provider from {MetadataUrl}: the previous copy is used.");
        }

        public static void MetadataRefreshFailed(this ILogger logger, string metadataUrl, Exception ex)
        {
            _metadataRefreshFailed(logger, metadataUrl, ex);
        }

        public static void ExceptionProcessingMessage(this ILogger logger, Exception ex)
        {
            _exceptionProcessingMessage(logger, ex);
        }

        public static void MalformedRedirectUri(this ILogger logger, string uri)
        {
            _malformedRedirectUri(logger, uri, null);
        }

        public static void RemoteSignOutHandledResponse(this ILogger logger)
        {
            _remoteSignOutHandledResponse(logger, null);
        }

        public static void RemoteSignOutSkipped(this ILogger logger)
        {
            _remoteSignOutSkipped(logger, null);
        }

        public static void RemoteSignOutFailed(this ILogger logger)
        {
            _remoteSignOutFailed(logger, null);
        }

        public static void RemoteSignOut(this ILogger logger)
        {
            _remoteSignOut(logger, null);
        }
    }
}
