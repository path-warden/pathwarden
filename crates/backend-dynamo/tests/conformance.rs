use aws_sdk_dynamodb::config::{Credentials, Region};
use aws_sdk_dynamodb::types::{
    AttributeDefinition, AttributeValue, BillingMode, KeySchemaElement, KeyType,
    ScalarAttributeType,
};
use aws_sdk_dynamodb::Client;
use pw_backend::Backend;
use pw_backend_dynamo::DynamoBackend;
use pw_errs::Error;
use pw_test_support::TestResult;

fn local_client(endpoint: &str) -> Client {
    let config = aws_sdk_dynamodb::Config::builder()
        .behavior_version_latest()
        .endpoint_url(endpoint)
        .region(Region::new("us-east-1"))
        .credentials_provider(Credentials::new(
            "pathwarden",
            "pathwarden",
            None,
            None,
            "dynamodb-local",
        ))
        .build();
    Client::from_conf(config)
}

async fn create_table(client: &Client, table: &str) -> TestResult {
    client
        .create_table()
        .table_name(table)
        .billing_mode(BillingMode::PayPerRequest)
        .key_schema(
            KeySchemaElement::builder()
                .attribute_name("pk")
                .key_type(KeyType::Hash)
                .build()?,
        )
        .attribute_definitions(
            AttributeDefinition::builder()
                .attribute_name("pk")
                .attribute_type(ScalarAttributeType::S)
                .build()?,
        )
        .send()
        .await?;
    Ok(())
}

#[tokio::test]
#[ignore = "requires DYNAMODB_ENDPOINT and is owned by the DynamoDB-Local integration job"]
async fn dynamodb_local_passes_conformance_and_rejects_malformed_rows() -> TestResult {
    let endpoint = std::env::var("DYNAMODB_ENDPOINT")?;
    let client = local_client(&endpoint);
    let table = format!("pathwarden-conformance-{}", std::process::id());
    create_table(&client, &table).await?;

    let backend = DynamoBackend::new(client.clone(), &table);
    pw_backend::backendtest::run_conformance(backend.as_ref()).await?;

    client
        .put_item()
        .table_name(&table)
        .item("pk", AttributeValue::S("/malformed".to_string()))
        .item("revision", AttributeValue::S("1".to_string()))
        .send()
        .await?;
    assert!(matches!(
        backend.get("/malformed").await,
        Err(Error::Internal(message)) if message.contains("missing value")
    ));

    backend.close().await?;
    client.delete_table().table_name(&table).send().await?;
    Ok(())
}
