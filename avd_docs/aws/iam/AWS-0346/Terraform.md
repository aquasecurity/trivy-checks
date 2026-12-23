
Allowing Get* along with Put* on all Resources can potentially allow unauthorized access and/or information disclosure from sensitive buckets.

```hcl
resource "aws_iam_policy" "good_example" {
  name = "good_example"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect = "Allow"
        Action = [
          "s3:Get*",
          "s3:Put*"
        ]
        Resource = [
          "arn:aws:s3:::examplebucket",
          "arn:aws:s3:::examplebucket/*"
        ]
      }
    ]
  })
}
```


