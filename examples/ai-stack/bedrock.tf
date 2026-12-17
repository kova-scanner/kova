# Deliberately incomplete static scan fixture. No deployments are required.
resource "aws_iam_role" "demo" {
  name = "example-agent"
}
resource "aws_bedrockagent_agent" "demo" {
  agent_resource_role_arn = aws_iam_role.demo.arn
}
resource "aws_iam_role_policy_attachment" "demo" {
  role       = aws_iam_role.demo.name
  policy_arn = "arn:aws:iam::aws:policy/AdministratorAccess"
}
