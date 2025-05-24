use argh::FromArgs;
use dashmap::DashMap;
use static_init::dynamic;
use anyhow::Result;
use tokio::{net::{TcpListener, TcpStream}, sync::RwLock};
use lib::{network::Message, types::Blockchain};
use std::{net::{TcpListener, TcpStream}, path::Path};

#[dynamic]
pub static BLOCKCHAIN: RwLock<Blockchain> = RwLock::new(Blockchain::new()); 

#[dynamic]
pub static NODES: DashMap<String, TcpStream> = DashMap::new();

mod handler;
mod util;

#[derive(FromArgs)]
struct Args {
    #[argh(option, default = "9000")]
    /// port number
    port: u16,
    #[argh(option, default = "String::from(\"./blockchain.cbor\")")]
    /// blockchain file location
    blockchain_file: String,
    #[argh(positional)]
    /// addresses of initial node
    nodes: Vec<String>,
}

pub async fn populate_connections(nodes: &[String]) -> Result<()> {
    println!("trying to connect to other nodes...");
    for node in nodes {
        println!("connecting to {}", node);
        let mut stream = TcpStream::connect(&node).await?;
        let message = Message::DiscoverNodes;
        message.send_async(&mut stream).await?;
        println!("sent DiscoverNodes to {}", node);
        let message = Message::receive_async(&mut stream).await?;

        match message {
            Message::NodeList(child_nodes) => {
                println!("received NodeList from {}", node);
                for  child_node in child_nodes {
                    println!("assing node {}", child_node);
                    let new_stream = TcpStream::connect(&child_node).await?;
                    crate::NODES.insert(child_node, new_stream);
                }
            } _ => {
                println!("unexpected message from {}", node);
            }
        } 
        crate::NODES.insert(node.clone(), stream);
    }
    
    Ok(())
}

/// potential security problem attack might create a bogus node 
/// with very long blockchain and it would propagate from there
pub async fn find_longest_chain_node() -> Result<(String, u32)> {
    println!("finding nodes woth the highest blockchain length...");
    let mut longest_name = String::new();
    let mut longest_count = 0;
    let all_nodes = crate::NODES.iter().map(|x| x.key().clone()).collect::<Vec<_>>();
    for node in all_nodes {
        println!("asking {} for blockchain length", node);
        let mut stream = crate::NODES.get_mut(&node).context("no node")?;
        let message = Message::AskDifference(0);
        message.send_async(&mut *stream).await.unwrap();
        println!("sent AskDifference to {}", node);
        let message = Message::receive_async(&mut *stream).await?;
        match message {
            Message::Difference(count) => {
                println!("received Difference from {}", node);
                if count > longest_count {
                    println!("new longest vlockchain: \
                    {} blocks from {node}", count);
                     longest_count = count;
                     longest_name = node;
                }
            } e => {
                println!("unexpected message from {}: {:?}", node, e);
            }
        }
    }
    Ok((longest_name, longest_count as u32))
}

pub async fn download_blockchain(node: &str, count: u32) -> Result<()> {
    let mut stream = crate::NODES.get_mut(node).unwrap();
    for i in 0..count as usize {
        let message = Message::FetchBlock(i);
        message.send_async(&mut *stream).await?;
        let message = Message::receive_async(&mut *stream).await?;
        match message {
            Message::NewBlock(block) => {
                let mut blockchain = crate::BLOCKCHAIN.write().await;
                blockchain.add_block(block)?;
            } _ => {
                println!("unexpected message from {}", node);
            }
        }
    }
    Ok(())
}



#[tokio::main]
async fn main() -> Result<()> {
    let args: Args = argh::from_env();

    let port = args.port;
    let blockchain_file = args.blockchain_file;
    let nodes = args.nodes;

    if Path::new(&blockchain_file).exists() {
        util::load_blockchain(&blockchain_file).await?;
    } else {
        println!("blockchain file does not exist!");
        util::populate_connections(&nodes).await?;
        println!("total amount of nodes: {}", NODES.len());
        if nodes.is_empty() {
            println!("no initila nodes provided, starting as a seed node");
        } else {
            let (longest_name, longest_count) = util::find_longest_chain_node().await?;
            // request the blockchain from the node with the longest blockchain
            util::download_blockchain(&longest_name, longest_count).await?;
            println!("blockchain downloaded from {}", longest_name);

            // recalculate utxos
            {
                let mut blockcahin = BLOCKCHAIN.write().await;
                blockchain.rebuild_utxos();
            }
            // try to adjust difficulty
            {
                let mut blockcahin = BLOCKCHAIN.write().await;
                blockchain.try_adjust_target();
            }
        }
    }

    tokio::spawn(util::cleanup());
    tokio::spawn(util::save(blockchain_file.clone()));

    let addr = format!("0.0.0.0:{}", port);
    let listener = TcpListener::bind(&addr).await?;
    println!("Listening on {}", addr);
    loop {
        let (socket, _) = listener.accept().await?;
        tokio::spawn(handler::handle_connection(socket));
    }
}
