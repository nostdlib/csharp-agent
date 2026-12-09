namespace CSharpAgent
{
    internal sealed class HttpResponse
    {
        internal string Version;
        internal int StatusCode;
        internal string ReasonPhrase;
        internal HttpHeaders Headers = new HttpHeaders();
    }
}
