// OraFN - redirection iOS (Fortnite 8.51, CL-6165369).
// Le jeu iOS passe par NSURLSession / NSMutableURLRequest (pas curl) : on remplace
// a la volee l'hote des URL Epic par la back-end OraFN, et on accepte tous les
// certificats TLS (SSL bypass). Aucune adresse memoire : marche sans offsets.

#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <QuartzCore/QuartzCore.h>
#import <objc/runtime.h>

static NSString *const kBackend = @"http://178.239.114.248:3551";

// Domaines Epic a rediriger (le CDN download.epicgames.com reste chez Epic :
// c'est la que le jeu telecharge ses donnees).
static BOOL OraShouldRedirect(NSString *host) {
    if (host.length == 0) return NO;
    host = host.lowercaseString;
    static NSArray<NSString *> *domains;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        domains = @[ @"game-social.epicgames.com", @"ol.epicgames.com", @"ol.epicgames.net",
                     @"on.epicgames.com", @"ak.epicgames.com", @"epicgames.dev" ];
    });
    for (NSString *d in domains) {
        if ([host isEqualToString:d] || [host hasSuffix:[@"." stringByAppendingString:d]]) return YES;
    }
    return NO;
}

static NSURL *OraRewrite(NSURL *url) {
    if (!url || !OraShouldRedirect(url.host)) return url;
    NSURLComponents *src = [NSURLComponents componentsWithURL:url resolvingAgainstBaseURL:NO];
    NSURLComponents *dst = [NSURLComponents componentsWithString:kBackend];
    dst.percentEncodedPath = src.percentEncodedPath.length ? src.percentEncodedPath : @"/";
    dst.percentEncodedQuery = src.percentEncodedQuery;
    NSURL *out = dst.URL ?: url;
    NSLog(@"[OraFN] %@ -> %@", url.absoluteString, out.absoluteString);
    return out;
}

static void OraSwizzle(Class cls, SEL sel, IMP newImp, IMP *orig) {
    Method m = class_getInstanceMethod(cls, sel);
    if (!m) { NSLog(@"[OraFN] methode absente: %@", NSStringFromSelector(sel)); return; }
    *orig = method_setImplementation(m, newImp);
}

// -[NSURLRequest initWithURL:cachePolicy:timeoutInterval:] (initialiseur de base)
static IMP orig_init;
static id hook_init(id self, SEL _cmd, NSURL *url, NSURLRequestCachePolicy p, NSTimeInterval t) {
    return ((id (*)(id, SEL, NSURL *, NSURLRequestCachePolicy, NSTimeInterval))orig_init)(self, _cmd, OraRewrite(url), p, t);
}

// -[NSMutableURLRequest setURL:]
static IMP orig_setURL;
static void hook_setURL(id self, SEL _cmd, NSURL *url) {
    ((void (*)(id, SEL, NSURL *))orig_setURL)(self, _cmd, OraRewrite(url));
}

// SSL bypass : toute demande d'authentification serveur est acceptee.
static NSMutableDictionary<NSString *, NSValue *> *origChallenges; // classe -> IMP d'origine
static IMP OraOrigChallenge(id self) {
    for (Class c = object_getClass(self); c; c = class_getSuperclass(c)) {
        NSValue *v = origChallenges[NSStringFromClass(c)];
        if (v) return (IMP)v.pointerValue;
    }
    return NULL;
}
static void hook_challenge(id self, SEL _cmd, NSURLSession *s, NSURLSessionTask *task,
                           NSURLAuthenticationChallenge *ch,
                           void (^done)(NSURLSessionAuthChallengeDisposition, NSURLCredential *)) {
    if ([ch.protectionSpace.authenticationMethod isEqualToString:NSURLAuthenticationMethodServerTrust]) {
        done(NSURLSessionAuthChallengeUseCredential, [NSURLCredential credentialForTrust:ch.protectionSpace.serverTrust]);
        return;
    }
    IMP orig = OraOrigChallenge(self);
    if (orig)
        ((void (*)(id, SEL, NSURLSession *, NSURLSessionTask *, NSURLAuthenticationChallenge *, id))orig)(self, _cmd, s, task, ch, done);
    else
        done(NSURLSessionAuthChallengePerformDefaultHandling, nil);
}

// ---------------------------------------------------------------------------
// Ecran de connexion OraFN (equivalent de LoginActivity Android).
// Le jeu lit sa ligne de commande dans main(), avant l'UI : on ajoute
// -AUTH_LOGIN / -AUTH_PASSWORD a -[NSProcessInfo arguments] depuis les
// identifiants enregistres. Si l'utilisateur change de compte, l'app se ferme
// pour qu'il la rouvre avec les nouveaux identifiants.
// ---------------------------------------------------------------------------
static NSString *const kEmailKey = @"OraFN_email";
static NSString *const kPassKey  = @"OraFN_password";
static NSString *gLaunchEmail, *gLaunchPass; // identifiants passes au jeu a ce lancement

static IMP orig_arguments;
static NSArray *hook_arguments(id self, SEL _cmd) {
    NSArray *args = ((NSArray *(*)(id, SEL))orig_arguments)(self, _cmd);
    if (gLaunchEmail.length && gLaunchPass.length) {
        NSMutableArray *m = [args mutableCopy];
        [m addObjectsFromArray:@[ @"-AUTH_TYPE=epic",
                                  [@"-AUTH_LOGIN=" stringByAppendingString:gLaunchEmail],
                                  [@"-AUTH_PASSWORD=" stringByAppendingString:gLaunchPass] ]];
        return m;
    }
    return args;
}

static UIColor *OraRGB(int r, int g, int b) { return [UIColor colorWithRed:r/255.0 green:g/255.0 blue:b/255.0 alpha:1]; }

@interface OraLoginController : UIViewController <UITextFieldDelegate>
@property (nonatomic, copy) void (^onPlay)(void);
@property (nonatomic, strong) UITextField *email, *pass;
@property (nonatomic, strong) UIButton *button;
@property (nonatomic, strong) UILabel *status;
@property (nonatomic, strong) UIActivityIndicatorView *spinner;
@end

@implementation OraLoginController
- (UIInterfaceOrientationMask)supportedInterfaceOrientations { return UIInterfaceOrientationMaskLandscape; }
- (BOOL)prefersStatusBarHidden { return YES; }
- (BOOL)prefersHomeIndicatorAutoHidden { return YES; }

- (UITextField *)fieldWithPlaceholder:(NSString *)ph secure:(BOOL)secure {
    UITextField *f = [UITextField new];
    f.secureTextEntry = secure;
    f.textColor = UIColor.whiteColor;
    f.font = [UIFont systemFontOfSize:16];
    f.backgroundColor = [UIColor colorWithWhite:1 alpha:0.07];
    f.layer.cornerRadius = 10;
    f.layer.borderWidth = 1;
    f.layer.borderColor = [UIColor colorWithWhite:1 alpha:0.12].CGColor;
    f.leftView = [[UIView alloc] initWithFrame:CGRectMake(0, 0, 14, 1)];
    f.leftViewMode = UITextFieldViewModeAlways;
    f.autocapitalizationType = UITextAutocapitalizationTypeNone;
    f.autocorrectionType = UITextAutocorrectionTypeNo;
    f.keyboardAppearance = UIKeyboardAppearanceDark;
    f.delegate = self;
    f.attributedPlaceholder = [[NSAttributedString alloc] initWithString:ph
        attributes:@{ NSForegroundColorAttributeName: [UIColor colorWithWhite:1 alpha:0.4] }];
    f.translatesAutoresizingMaskIntoConstraints = NO;
    [f.heightAnchor constraintEqualToConstant:48].active = YES;
    return f;
}

- (void)viewDidLoad {
    [super viewDidLoad];
    self.view.backgroundColor = OraRGB(10, 12, 20);

    CAGradientLayer *bg = [CAGradientLayer layer];
    bg.colors = @[ (id)OraRGB(18, 24, 48).CGColor, (id)OraRGB(8, 9, 14).CGColor ];
    bg.startPoint = CGPointMake(0, 0); bg.endPoint = CGPointMake(1, 1);
    bg.frame = UIScreen.mainScreen.bounds;
    bg.frame = CGRectMake(0, 0, MAX(bg.frame.size.width, bg.frame.size.height), MAX(bg.frame.size.width, bg.frame.size.height));
    [self.view.layer insertSublayer:bg atIndex:0];

    UIView *card = [UIView new];
    card.backgroundColor = [UIColor colorWithWhite:1 alpha:0.05];
    card.layer.cornerRadius = 18;
    card.layer.borderWidth = 1;
    card.layer.borderColor = [UIColor colorWithWhite:1 alpha:0.08].CGColor;
    card.translatesAutoresizingMaskIntoConstraints = NO;
    [self.view addSubview:card];

    UILabel *title = [UILabel new];
    title.text = @"ORAFN";
    title.font = [UIFont systemFontOfSize:34 weight:UIFontWeightHeavy];
    title.textColor = UIColor.whiteColor;
    title.textAlignment = NSTextAlignmentCenter;

    UILabel *sub = [UILabel new];
    sub.text = @"CHAPTER 1 · SEASON 8  —  v8.51";
    sub.font = [UIFont systemFontOfSize:12 weight:UIFontWeightSemibold];
    sub.textColor = OraRGB(0, 153, 255);
    sub.textAlignment = NSTextAlignmentCenter;

    self.email = [self fieldWithPlaceholder:@"Email" secure:NO];
    self.email.keyboardType = UIKeyboardTypeEmailAddress;
    self.email.returnKeyType = UIReturnKeyNext;
    self.pass = [self fieldWithPlaceholder:@"Mot de passe" secure:YES];
    self.pass.returnKeyType = UIReturnKeyGo;

    NSUserDefaults *d = NSUserDefaults.standardUserDefaults;
    self.email.text = [d stringForKey:kEmailKey];
    self.pass.text = [d stringForKey:kPassKey];

    self.button = [UIButton buttonWithType:UIButtonTypeSystem];
    [self.button setTitle:@"SE CONNECTER" forState:UIControlStateNormal];
    [self.button setTitleColor:UIColor.whiteColor forState:UIControlStateNormal];
    self.button.titleLabel.font = [UIFont systemFontOfSize:16 weight:UIFontWeightBold];
    self.button.backgroundColor = OraRGB(0, 153, 255);
    self.button.layer.cornerRadius = 10;
    self.button.translatesAutoresizingMaskIntoConstraints = NO;
    [self.button.heightAnchor constraintEqualToConstant:50].active = YES;
    [self.button addTarget:self action:@selector(login) forControlEvents:UIControlEventTouchUpInside];

    self.status = [UILabel new];
    self.status.font = [UIFont systemFontOfSize:13];
    self.status.textColor = [UIColor colorWithWhite:1 alpha:0.6];
    self.status.textAlignment = NSTextAlignmentCenter;
    self.status.numberOfLines = 2;
    self.status.text = @"Connecte-toi avec ton compte OraFN";

    self.spinner = [[UIActivityIndicatorView alloc] initWithActivityIndicatorStyle:UIActivityIndicatorViewStyleWhite];
    self.spinner.hidesWhenStopped = YES;
    self.spinner.translatesAutoresizingMaskIntoConstraints = NO;
    [self.button addSubview:self.spinner];
    [self.spinner.centerYAnchor constraintEqualToAnchor:self.button.centerYAnchor].active = YES;
    [self.spinner.trailingAnchor constraintEqualToAnchor:self.button.trailingAnchor constant:-16].active = YES;

    UIStackView *stack = [[UIStackView alloc] initWithArrangedSubviews:@[ title, sub, self.email, self.pass, self.button, self.status ]];
    stack.axis = UILayoutConstraintAxisVertical;
    stack.spacing = 12;
    [stack setCustomSpacing:22 afterView:sub];
    [stack setCustomSpacing:18 afterView:self.pass];
    stack.translatesAutoresizingMaskIntoConstraints = NO;
    [card addSubview:stack];

    UILayoutGuide *g = self.view.safeAreaLayoutGuide;
    [NSLayoutConstraint activateConstraints:@[
        [card.centerXAnchor constraintEqualToAnchor:g.centerXAnchor],
        [card.centerYAnchor constraintEqualToAnchor:g.centerYAnchor],
        [card.widthAnchor constraintEqualToConstant:380],
        [card.heightAnchor constraintLessThanOrEqualToAnchor:g.heightAnchor constant:-16],
        [stack.topAnchor constraintEqualToAnchor:card.topAnchor constant:24],
        [stack.bottomAnchor constraintEqualToAnchor:card.bottomAnchor constant:-20],
        [stack.leadingAnchor constraintEqualToAnchor:card.leadingAnchor constant:24],
        [stack.trailingAnchor constraintEqualToAnchor:card.trailingAnchor constant:-24],
    ]];
}

- (BOOL)textFieldShouldReturn:(UITextField *)f {
    if (f == self.email) [self.pass becomeFirstResponder]; else [self login];
    return YES;
}

- (void)setBusy:(BOOL)busy text:(NSString *)text error:(BOOL)error {
    self.button.enabled = !busy;
    self.button.alpha = busy ? 0.6 : 1;
    busy ? [self.spinner startAnimating] : [self.spinner stopAnimating];
    self.status.text = text;
    self.status.textColor = error ? OraRGB(255, 90, 90) : [UIColor colorWithWhite:1 alpha:0.6];
}

- (void)login {
    [self.view endEditing:YES];
    NSString *email = [self.email.text stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceCharacterSet];
    NSString *pass = self.pass.text ?: @"";
    if (!email.length || !pass.length) { [self setBusy:NO text:@"Entre ton email et ton mot de passe." error:YES]; return; }
    [self setBusy:YES text:@"Connexion..." error:NO];

    NSURLComponents *c = [NSURLComponents componentsWithString:[kBackend stringByAppendingString:@"/api/launcher/login"]];
    c.queryItems = @[ [NSURLQueryItem queryItemWithName:@"email" value:email],
                      [NSURLQueryItem queryItemWithName:@"password" value:pass] ];
    // '+' n'est pas encode par NSURLComponents mais le serveur le lit comme un espace.
    c.percentEncodedQuery = [c.percentEncodedQuery stringByReplacingOccurrencesOfString:@"+" withString:@"%2B"];
    NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:c.URL cachePolicy:NSURLRequestReloadIgnoringCacheData timeoutInterval:15];

    [[NSURLSession.sharedSession dataTaskWithRequest:req completionHandler:^(NSData *data, NSURLResponse *resp, NSError *err) {
        NSInteger code = [(NSHTTPURLResponse *)resp statusCode];
        NSString *body = data ? [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding] : nil;
        dispatch_async(dispatch_get_main_queue(), ^{
            if (err) { [self setBusy:NO text:@"Serveur injoignable. Verifie ta connexion." error:YES]; return; }
            if (code != 200) {
                NSString *msg = code == 404 ? @"Compte introuvable." : (code == 401 || code == 403) ? @"Mot de passe incorrect." : (body.length && body.length < 120 ? body : @"Connexion refusee.");
                [self setBusy:NO text:msg error:YES];
                return;
            }
            NSDictionary *json = [NSJSONSerialization JSONObjectWithData:data options:0 error:nil];
            NSString *name = [json isKindOfClass:NSDictionary.class] ? json[@"username"] : nil;
            NSUserDefaults *d = NSUserDefaults.standardUserDefaults;
            [d setObject:email forKey:kEmailKey];
            [d setObject:pass forKey:kPassKey];
            [d synchronize];

            if ([email isEqualToString:gLaunchEmail ?: @""] && [pass isEqualToString:gLaunchPass ?: @""]) {
                [self setBusy:YES text:[NSString stringWithFormat:@"Bienvenue %@ !", name ?: @""] error:NO];
                if (self.onPlay) self.onPlay();
                return;
            }
            // Nouveaux identifiants : le jeu doit redemarrer pour les recevoir.
            [self setBusy:NO text:@"" error:NO];
            UIAlertController *a = [UIAlertController alertControllerWithTitle:[NSString stringWithFormat:@"Connecte : %@", name ?: email]
                message:@"OraFN va se fermer. Rouvre l'app pour jouer." preferredStyle:UIAlertControllerStyleAlert];
            [a addAction:[UIAlertAction actionWithTitle:@"OK" style:UIAlertActionStyleDefault handler:^(UIAlertAction *x) { exit(0); }]];
            [self presentViewController:a animated:YES completion:nil];
        });
    }] resume];
}
@end

// Retarde -application:didFinishLaunchingWithOptions: du jeu jusqu'a la connexion.
static UIWindow *gLoginWindow;
static NSMutableDictionary<NSString *, NSValue *> *origLaunch;
static BOOL hook_didFinish(id self, SEL _cmd, UIApplication *app, NSDictionary *opts) {
    IMP orig = NULL;
    for (Class c = object_getClass(self); c && !orig; c = class_getSuperclass(c))
        orig = (IMP)[origLaunch[NSStringFromClass(c)] pointerValue];
    if (!orig) return YES;

    gLoginWindow = [[UIWindow alloc] initWithFrame:UIScreen.mainScreen.bounds];
    OraLoginController *vc = [OraLoginController new];
    __weak id weakSelf = self;
    vc.onPlay = ^{
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.4 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
            gLoginWindow.hidden = YES;
            gLoginWindow = nil;
            ((BOOL (*)(id, SEL, UIApplication *, NSDictionary *))orig)(weakSelf, _cmd, app, opts);
        });
    };
    gLoginWindow.rootViewController = vc;
    gLoginWindow.windowLevel = UIWindowLevelAlert + 1;
    [gLoginWindow makeKeyAndVisible];
    return YES;
}

static IMP orig_setDelegate;
static void hook_setDelegate(id self, SEL _cmd, id delegate) {
    SEL sel = @selector(application:didFinishLaunchingWithOptions:);
    Class cls = object_getClass(delegate);
    if (delegate && !origLaunch[NSStringFromClass(cls)]) {
        Method m = class_getInstanceMethod(cls, sel);
        if (m) {
            if (!origLaunch) origLaunch = [NSMutableDictionary new];
            origLaunch[NSStringFromClass(cls)] = [NSValue valueWithPointer:(const void *)method_setImplementation(m, (IMP)hook_didFinish)];
            NSLog(@"[OraFN] ecran de connexion branche sur %@", NSStringFromClass(cls));
        }
    }
    ((void (*)(id, SEL, id))orig_setDelegate)(self, _cmd, delegate);
}

__attribute__((constructor)) static void OraInit(void) {
    @autoreleasepool {
        NSUserDefaults *d = NSUserDefaults.standardUserDefaults;
        gLaunchEmail = [d stringForKey:kEmailKey];
        gLaunchPass = [d stringForKey:kPassKey];
        OraSwizzle([NSProcessInfo class], @selector(arguments), (IMP)hook_arguments, &orig_arguments);
        // Unreal : le delegate est IOSAppDelegate, cree par UIApplicationMain sans
        // passer par -setDelegate: -> on l'accroche directement.
        Class ue = objc_getClass("IOSAppDelegate");
        Method dm = ue ? class_getInstanceMethod(ue, @selector(application:didFinishLaunchingWithOptions:)) : NULL;
        if (dm) {
            origLaunch = [NSMutableDictionary new];
            origLaunch[@"IOSAppDelegate"] = [NSValue valueWithPointer:(const void *)method_setImplementation(dm, (IMP)hook_didFinish)];
            NSLog(@"[OraFN] ecran de connexion branche sur IOSAppDelegate");
        } else {
            OraSwizzle([UIApplication class], @selector(setDelegate:), (IMP)hook_setDelegate, &orig_setDelegate);
        }

        OraSwizzle([NSURLRequest class], @selector(initWithURL:cachePolicy:timeoutInterval:), (IMP)hook_init, &orig_init);
        OraSwizzle([NSMutableURLRequest class], @selector(setURL:), (IMP)hook_setURL, &orig_setURL);

        // Delegates de session du jeu qui gerent les challenges TLS.
        SEL ch = @selector(URLSession:task:didReceiveChallenge:completionHandler:);
        origChallenges = [NSMutableDictionary new];
        unsigned int n = 0;
        Class *classes = objc_copyClassList(&n);
        for (unsigned int i = 0; i < n; i++) {
            Method m = class_getInstanceMethod(classes[i], ch);
            if (m && class_getSuperclass(classes[i]) && !class_getInstanceMethod(class_getSuperclass(classes[i]), ch)) {
                IMP orig = method_setImplementation(m, (IMP)hook_challenge);
                origChallenges[NSStringFromClass(classes[i])] = [NSValue valueWithPointer:(const void *)orig];
                NSLog(@"[OraFN] SSL bypass sur %s", class_getName(classes[i]));
            }
        }
        free(classes);
        NSLog(@"[OraFN] redirection active vers %@", kBackend);
    }
}
