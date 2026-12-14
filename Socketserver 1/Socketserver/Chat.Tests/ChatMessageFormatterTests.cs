using NUnit.Framework;

public class ChatMessageFormatterTests
{
    [Test]
    public void Format_IncludesUsernameAndMessage()
    {
        // Arrange
        string username = "Anna";
        string message = "Hallo";

        // Act
        string result = ChatMessageFormatter.Format(username, message);

        // Assert
        Assert.That(result, Is.EqualTo("[Anna]: Hallo"));
    }

    [Test]
    public void Format_ServerMessage()
    {
        string result = ChatMessageFormatter.Format("Server", "Wartung ab 10 Uhr");

        Assert.That(result, Is.EqualTo("[Server]: Wartung ab 10 Uhr"));
    }

    [Test]
    public void Format_MessageContainingColon()
    {
        string result = ChatMessageFormatter.Format("David", "Status: bereit");

        Assert.That(result, Is.EqualTo("[David]: Status: bereit"));
    }
}
