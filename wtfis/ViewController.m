#import "ViewController.h"
#include "kernel_memory.h"
#include "jailbreak.h"
#include "trigon-legacy.h"

@interface ViewController ()

@end

@implementation ViewController

- (void)viewDidLoad {
    NSArray* dirs = [[NSFileManager defaultManager] contentsOfDirectoryAtPath:@"/var" error:Nil];
    if(dirs){
        NSLog(@"[!] Already jailbroken, bailing.");
        exit(0);
    }
    [super viewDidLoad];
}

- (IBAction)go:(UIButton*)sender {
    [sender setEnabled:NO];
    [sender setTitle:@"Exploiting..." forState:UIControlStateDisabled];
    ret_t ret = trigon_legacy();
    if(ret != RET_SUCCESS) {
        NSLog(@"[!] Failed to get tfp0!");
        [sender setTitle:@"wtf?" forState:UIControlStateDisabled];
        [sender setNeedsLayout];
        [sender layoutIfNeeded];
        return;
    }
    int lol = jailbreak();
    if(lol){
        UIAlertView *alert = [[UIAlertView alloc] initWithTitle:@"LOG" message:@"Fail" delegate:self cancelButtonTitle:@"OK" otherButtonTitles:@"OK", nil];
        [alert show];
    }
}


- (void)didReceiveMemoryWarning {
    [super didReceiveMemoryWarning];
    // Dispose of any resources that can be recreated.
}


@end
