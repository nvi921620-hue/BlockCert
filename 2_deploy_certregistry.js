// migrations/2_deploy_certregistry.js
const CertRegistry = artifacts.require('CertRegistry');

module.exports = function (deployer, network, accounts) {
  console.log('='.repeat(55));
  console.log('Deploying CertRegistry.sol lên', network.toUpperCase());
  console.log('Account :', accounts[0]);
  console.log('='.repeat(55));

  deployer.deploy(CertRegistry).then(instance => {
    console.log('\n✅ Deploy thành công!');
    console.log('Contract address :', instance.address);
    console.log('Network          :', network === 'sepolia' ? 'Sepolia Testnet (11155111)' : network);
    if (network === 'sepolia') {
      console.log('Etherscan        :', `https://sepolia.etherscan.io/address/${instance.address}`);
    }
    console.log('\n📋 Copy vào backend/.env:');
    console.log(`ETH_CONTRACT_ADDRESS=${instance.address}`);
    console.log(`ETH_FROM_ADDRESS=${accounts[0]}`);
    console.log('='.repeat(55));
  });
};
